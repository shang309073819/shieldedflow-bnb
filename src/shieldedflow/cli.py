"""CLI entry point for ShieldedFlow BNB."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .crypto_utils import sha256_canonical
from .mcp_server import ShieldedFlowMCPServer
from .near_intents import NearIntentsClient, NearIntentsConfig
from .workflow import run_live_audit


def cmd_run_live(args: argparse.Namespace) -> int:
    cfg = NearIntentsConfig.from_env(args.env_file)
    out_path = Path(args.output).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with NearIntentsClient(cfg) as client:
        bundle = run_live_audit(client)
    out_path.write_text(json.dumps(bundle, indent=2, ensure_ascii=False), encoding="utf-8")
    ev = bundle["evidence"]
    sm = ev["summary_metrics"]
    auth = ev["erc191_user_session_proof"]
    print(f"ShieldedFlow BNB live audit completed: {ev['run_id']}")
    print(f"  NEAR Salt / Block : {auth['salt_hex']} (block {auth['near_block_height']})")
    print(f"  ERC-191 Session   : {auth['signer_id']} (private_balances_read={auth['private_balances_read']}, refresh={auth['session_refresh_verified']})")
    print(f"  Live BNB Routes   : {sm['live_bnb_corridors_verified']} corridors + {sm['split_tranches_quoted_live']} anti-correlation tranches (avg spread {sm['avg_spread_bps']} bps, ETA {sm['avg_settlement_eta_seconds']}s)")
    print(f"  BscScan Exposure  : {sm['public_exposure_score']}/100 (Public Bridge) -> {sm['shieldedflow_exposure_score']}/100 (ShieldedFlow) [-{sm['exposure_reduction_pct']}%]")
    print(f"  Agent Policy Gate : {sm['policy_approved_count']} APPROVED / {sm['policy_timelock_count']} TIMELOCK_HELD / {sm['policy_blocked_count']} BLOCKED")
    print(f"  Merkle Receipt    : verified={sm['merkle_receipt_verified']} root={ev['selective_disclosure_receipt']['merkle_root'][:18]}...")
    print(f"  Evidence SHA-256  : {bundle['evidence_sha256']}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    raw = json.loads(Path(args.evidence).read_text(encoding="utf-8"))
    expected = raw.get("evidence_sha256", "")
    computed = sha256_canonical(raw["evidence"])
    ok = expected == computed
    print(f"SHA-256 Expected : {expected}")
    print(f"SHA-256 Computed : {computed}")
    print(f"Integrity Valid  : {ok}")
    return 0 if ok else 1


def cmd_mcp(_args: argparse.Namespace) -> int:
    ShieldedFlowMCPServer().serve_stdio()
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="shieldedflow", description="ShieldedFlow BNB — Confidential AI Agent Treasury on NEAR Confidential Intents")
    sub = p.add_subparsers(dest="cmd", required=True)

    pr = sub.add_parser("run-live", help="Run live NEAR Confidential Intents audit, quotes, splits, policy gates & Merkle receipts")
    pr.add_argument("--env-file", default=None)
    pr.add_argument("--output", default="docs/data/live_evidence.json")
    pr.set_defaults(func=cmd_run_live)

    pv = sub.add_parser("verify-evidence", help="Verify canonical SHA-256 of live_evidence.json")
    pv.add_argument("evidence")
    pv.set_defaults(func=cmd_verify)

    pm = sub.add_parser("mcp", help="Run 6-tool stdio JSON-RPC 2.0 MCP server")
    pm.set_defaults(func=cmd_mcp)

    ns = p.parse_args(argv)
    return ns.func(ns)


if __name__ == "__main__":
    sys.exit(main())
