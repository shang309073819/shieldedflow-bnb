"""6-tool Stdio JSON-RPC 2.0 MCP server for autonomous BNB Chain confidential treasury agents."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from .crypto_utils import sha256_canonical
from .near_intents import NearIntentsClient
from .policy_engine import AgentGrantPolicy, PayoutIntent, evaluate_payout
from .privacy_analyzer import plan_anti_correlation_splits, score_onchain_exposure
from .receipts import verify_merkle_inclusion

SERVER_INFO = {"name": "shieldedflow-bnb-mcp", "version": "0.1.0"}

TOOLS_SPEC = [
    {
        "name": "list_bnb_tokens",
        "description": "Query live BNB Chain (BSC) tokens supported by NEAR Confidential Intents 1Click API.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "evaluate_agent_payout_policy",
        "description": "Evaluate a proposed BNB Chain confidential agent payout against fail-closed spending cap, confidentiality mandate, denylist, and timelock gates.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "payout_id": {"type": "string"},
                "label": {"type": "string"},
                "origin_chain": {"type": "string"},
                "origin_symbol": {"type": "string"},
                "dest_chain": {"type": "string"},
                "dest_symbol": {"type": "string"},
                "amount_usd": {"type": "number"},
                "recipient": {"type": "string"},
                "confidentiality": {"type": "string"},
            },
            "required": ["payout_id", "dest_chain", "amount_usd", "recipient"],
        },
    },
    {
        "name": "plan_anti_correlation_splits",
        "description": "Generate non-uniform odd-cent split tranches and randomized delay windows to break cross-chain amount & timing correlation.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "total_usd": {"type": "number"},
                "num_tranches": {"type": "integer"},
                "seed": {"type": "string"},
            },
            "required": ["total_usd"],
        },
    },
    {
        "name": "score_privacy_exposure",
        "description": "Compare BscScan on-chain metadata exposure across public_bridge, basic, advanced_split, and confidential_intents.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "settlement_mode": {"type": "string"},
                "amount_usd": {"type": "number"},
                "num_tranches": {"type": "integer"},
                "has_timing_jitter": {"type": "boolean"},
            },
            "required": ["settlement_mode", "amount_usd"],
        },
    },
    {
        "name": "verify_merkle_receipt",
        "description": "Verify a single selectively disclosed contractor payout proof against a batch Merkle root without revealing other recipients.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "disclosable_leaf": {"type": "object"},
                "merkle_proof": {"type": "array"},
                "expected_root": {"type": "string"},
            },
            "required": ["disclosable_leaf", "merkle_proof", "expected_root"],
        },
    },
    {
        "name": "verify_live_evidence",
        "description": "Cryptographically verify the canonical SHA-256 digest of a ShieldedFlow BNB live NEAR Confidential Intents evidence bundle.",
        "inputSchema": {
            "type": "object",
            "properties": {"evidence_path": {"type": "string"}},
            "required": ["evidence_path"],
        },
    },
]


class ShieldedFlowMCPServer:
    def __init__(self, policy: AgentGrantPolicy | None = None) -> None:
        self.policy = policy or AgentGrantPolicy(agent_id="mcp-treasury-agent")

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any] | None:
        req_id = req.get("id")
        method = req.get("method", "")
        params = req.get("params") or {}

        if method == "notifications/initialized":
            return None
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {"tools": {}},
                    "serverInfo": SERVER_INFO,
                },
            }
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_SPEC}}
        if method == "tools/call":
            try:
                out = self._dispatch(params.get("name", ""), params.get("arguments") or {})
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps(out, indent=2)}], "isError": False},
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps({"error": str(exc)})}], "isError": True},
                }
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown method: {method}"}}

    def _dispatch(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "list_bnb_tokens":
            with NearIntentsClient() as c:
                toks = c.list_tokens(blockchain="bsc")
            return {"chain": "bsc", "count": len(toks), "tokens": toks}
        if name == "evaluate_agent_payout_policy":
            payout = PayoutIntent(
                payout_id=args["payout_id"],
                label=args.get("label", args["payout_id"]),
                origin_chain=args.get("origin_chain", "bsc"),
                origin_symbol=args.get("origin_symbol", "USDC"),
                dest_chain=args["dest_chain"],
                dest_symbol=args.get("dest_symbol", "USDC"),
                amount_usd=float(args["amount_usd"]),
                recipient=args["recipient"],
                confidentiality=args.get("confidentiality", "advanced"),
            )
            return evaluate_payout(payout, self.policy).to_dict()
        if name == "plan_anti_correlation_splits":
            plans = plan_anti_correlation_splits(
                float(args["total_usd"]),
                num_tranches=int(args.get("num_tranches", 3)),
                seed=args.get("seed", "shieldedflow-bnb"),
            )
            return {"total_usd": float(args["total_usd"]), "tranches": [p.to_dict() for p in plans]}
        if name == "score_privacy_exposure":
            return score_onchain_exposure(
                settlement_mode=args["settlement_mode"],
                amount_usd=float(args["amount_usd"]),
                num_tranches=int(args.get("num_tranches", 1)),
                has_timing_jitter=bool(args.get("has_timing_jitter", False)),
            )
        if name == "verify_merkle_receipt":
            valid = verify_merkle_inclusion(args["disclosable_leaf"], args["merkle_proof"], args["expected_root"])
            return {"valid": valid, "expected_root": args["expected_root"]}
        if name == "verify_live_evidence":
            raw = json.loads(Path(args["evidence_path"]).read_text(encoding="utf-8"))
            expected = raw.get("evidence_sha256", "")
            computed = sha256_canonical(raw["evidence"])
            return {"valid": expected == computed, "expected_sha256": expected, "computed_sha256": computed}
        raise ValueError(f"Unknown tool: {name}")

    def serve_stdio(self) -> None:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            resp = self.handle_request(json.loads(line))
            if resp is not None:
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()
