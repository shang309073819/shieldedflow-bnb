# ShieldedFlow BNB

**Confidential AI Agent Treasury, Anti-Correlation Split-Settlement Router, Selective-Disclosure Merkle Receipts & 6-Tool MCP Server for BNB Chain on NEAR Confidential Intents.**

[![CI](https://github.com/shang309073819/shieldedflow-bnb/actions/workflows/ci.yml/badge.svg)](https://github.com/shang309073819/shieldedflow-bnb/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-1d4ed8.svg)](LICENSE)
[![Live Demo](https://img.shields.io/badge/Live%20Dashboard-GitHub%20Pages-1d4ed8)](https://shang309073819.github.io/shieldedflow-bnb/)

- **Live Interactive Dashboard & Merkle Verifier:** https://shang309073819.github.io/shieldedflow-bnb/
- **Demo Video & Pitch Deck (Release v0.1.0):** https://github.com/shang309073819/shieldedflow-bnb/releases/tag/v0.1.0
- **Hackathon Track:** BNB Privacy Hackathon — *NEAR Intents: Confidential Intents* (Nomination: **Confidential Agents** & **Confidential Payments**)

---

## Why Confidential Intents Matters on BNB Chain

Startups, DAOs, and autonomous AI agents holding treasuries on **BNB Smart Chain (BSC)** routinely pay global contractors, GPU/LLM vendors, and cross-chain sub-agents across Arbitrum, Base, Solana, NEAR, and Ethereum. Executing those payouts through public bridges or DEXs permanently exposes the entire corporate payroll graph, individual salaries, vendor wallets, and treasury runway on BscScan.

Even with **NEAR Confidential Intents** (private settlement on `intents.far`), NEAR's own security documentation warns about a critical residual threat: **naive 1:1 foreign-to-foreign swaps with round USD amounts and back-to-back timestamps can still be paired by on-chain observers.**

**ShieldedFlow BNB** solves both layers end-to-end:

```mermaid
flowchart LR
    A[AI Treasury Agent<br/>Claude Code / Cursor / Codex] -->|Stdio MCP| P[Fail-Closed Policy Guard<br/>Cap · Confidentiality · Timelock]
    P -->|APPROVED / TIMELOCK| S[Anti-Correlation Planner<br/>Odd-Cent Splits + Jitter]
    S -->|Live 1Click API| N[(NEAR Confidential Intents<br/>Private Shard · intents.far)]
    W[EVM Wallet ERC-191<br/>32B VersionedNonce] -->|POST /v0/auth/authenticate| N
    N -->|BSC -> ARB / BASE / SOL / NEAR / ETH| D[Cross-Chain Recipients]
    P --> M[Selective-Disclosure Merkle Receipt<br/>CFO Budget Proof · Zero Salary Leak]
    M --> V[Live GitHub Pages X-Ray<br/>WebCrypto SHA-256 & Merkle Verifier]
```

## Verified Live Production Results (Zero Mocks)

Every metric below was captured live against **`https://rpc.mainnet.near.org`** and **`https://1click.chaindefuser.com`** (`run_id: sf-20261230-075647-e79841`) and is cryptographically verifiable via `shieldedflow verify-evidence docs/data/live_evidence.json` or one-click WebCrypto SHA-256 on the live web app:

| Verification Dimension | Live Production Result |
| --- | --- |
| **Live `intents.near` Salt & ERC-191 Auth** | Fetched live `current_salt = 252812b3` (NEAR block `231335238`), built spec-compliant 32-byte Borsh `VersionedNonce`, signed ERC-191 empty intent, minted real `User-Session` JWT (`POST /v0/auth/authenticate`), verified `GET /v0/account/balances` and `POST /v0/auth/refresh` |
| **5 Live BNB Chain Confidential Corridors** | `BSC USDC → Arbitrum USDC` (**3.13 bps, 34s**), `BSC USDT → Base USDC` (**8.75 bps, 39s**), `BSC BNB → NEAR Intents USDC` (**32.89 bps, 35s**), `BSC USDC → Solana USDC` (**3.23 bps, 32s**), `BSC USDT → Ethereum USDC` (**11.06 bps, 42s**) — **avg 11.81 bps / 36.4s** |
| **Anti-Correlation Split-Tranche Routing ($1,200)** | Split into 3 live odd-cent quotes on BSC USDC → Arbitrum USDC: **`$487.05` (+0s)**, **`$346.30` (+52s)**, **`$366.65` (+103s)** — avg **3.05 bps**, breaking round-amount & timing fingerprinting |
| **BscScan Metadata Exposure Reduction** | **95/100** (Public Bridge) → **13/100** (ShieldedFlow + NEAR Confidential Intents) — **`-86.3%` exposure reduction** (and **6/100** for native `CONFIDENTIAL_INTENTS`) |
| **Fail-Closed Agent Grant & Timelock Guard** | **3 APPROVED** · **1 TIMELOCK_HELD** (`$1,200 >= $900` owner threshold) · **2 BLOCKED** (rejected rogue `public` unshielded payout & `$2,400` burn-address cap violation) |
| **Selective-Disclosure Merkle Receipt** | Merkle root `a7a067b4d192962886...` proves total spend `$2,529.50 <= $3,500.00` cap with **0 recipients exposed publicly**, plus per-contractor Merkle inclusion verification |
| **Canonical Evidence SHA-256** | `7030262c6e8d41634c715de74c946f23c07cb50fcefcee63ccc67cd3926fd6d3` |

---

## Quickstart (Reproduce in 60 Seconds)

```bash
git clone https://github.com/shang309073819/shieldedflow-bnb.git
cd shieldedflow-bnb
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# 1. Run 12 automated unit tests
pytest -v

# 2. Verify cryptographic integrity of captured live evidence
shieldedflow verify-evidence docs/data/live_evidence.json

# 3. Execute a fresh live run against NEAR Mainnet & 1Click Confidential Intents (zero funds needed)
shieldedflow run-live --output /tmp/fresh_evidence.json
```

### Connect the 6-Tool Stdio MCP Server to Claude Code / Cursor / Codex

```json
{
  "mcpServers": {
    "shieldedflow-bnb": {
      "command": "shieldedflow",
      "args": ["mcp"]
    }
  }
}
```

Tools exposed: `list_bnb_tokens`, `evaluate_agent_payout_policy`, `plan_anti_correlation_splits`, `score_privacy_exposure`, `verify_merkle_receipt`, `verify_live_evidence`.

Optional partner override: set `NEAR_INTENTS_API_KEY=<partner_jwt>` in `.env` or `~/.config/near-intents.env` to send explicit `confidentiality: "basic" | "advanced"` partner headers on `/v0/quote`. Without it, ShieldedFlow uses 1Click's Oct 27, 2026 default confidential settlement plus live ERC-191 `User-Session` authentication for private balance inspection.

## License

MIT — built by [Daniel Chen](https://shang309073819.github.io/).
