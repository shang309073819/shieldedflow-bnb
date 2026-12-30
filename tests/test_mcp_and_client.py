import json
import httpx

from shieldedflow.crypto_utils import sha256_canonical
from shieldedflow.mcp_server import ShieldedFlowMCPServer
from shieldedflow.near_intents import NearIntentsClient, NearIntentsConfig


def test_mcp_server_lists_all_6_tools_and_executes_policy_and_splits(tmp_path):
    srv = ShieldedFlowMCPServer()
    init = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init["result"]["serverInfo"]["name"] == "shieldedflow-bnb-mcp"

    tools = srv.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})["result"]["tools"]
    assert len(tools) == 6

    pol_resp = srv.handle_request({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "evaluate_agent_payout_policy",
            "arguments": {"payout_id": "X1", "dest_chain": "arb", "amount_usd": 250, "recipient": "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045", "confidentiality": "public"},
        },
    })
    assert json.loads(pol_resp["result"]["content"][0]["text"])["verdict"] == "BLOCKED"

    sp_resp = srv.handle_request({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {"name": "plan_anti_correlation_splits", "arguments": {"total_usd": 900.0, "num_tranches": 3}},
    })
    sp_data = json.loads(sp_resp["result"]["content"][0]["text"])
    assert round(sum(t["amount_usd"] for t in sp_data["tranches"]), 2) == 900.0

    ev = {"run_id": "demo"}
    f = tmp_path / "ev.json"
    f.write_text(json.dumps({"evidence_sha256": sha256_canonical(ev), "evidence": ev}))
    ver = srv.handle_request({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {"name": "verify_live_evidence", "arguments": {"evidence_path": str(f)}},
    })
    assert json.loads(ver["result"]["content"][0]["text"])["valid"] is True


def test_near_intents_client_mock_transport_quote_and_auth():
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v0/auth/authenticate":
            return httpx.Response(200, json={"accessToken": "tok-1", "refreshToken": "ref-1", "expiresIn": 900, "refreshExpiresIn": 3600})
        if req.url.path == "/v0/account/balances":
            return httpx.Response(200, json={"balances": []})
        if req.url.path == "/v0/quote":
            return httpx.Response(200, json={"timestamp": "2026-12-30T08:00:00Z", "quote": {"amountInFormatted": "500.0", "amountInUsd": "500.0", "amountOutFormatted": "499.7", "amountOutUsd": "499.7", "timeEstimate": 32}})
        return httpx.Response(404)

    http = httpx.Client(transport=httpx.MockTransport(handler))
    c = NearIntentsClient(NearIntentsConfig(), http_client=http)
    auth = c.authenticate_erc191(salt_hex="252812b3")
    assert auth["standard"] == "erc191"
    bal = c.get_confidential_balances()
    assert bal["balances"] == []
    q = c.request_quote(origin_asset="a", destination_asset="b", amount_base_units="500", refund_to="0x1", recipient="0x2")
    assert q["effective_spread_bps"] == 6.0
