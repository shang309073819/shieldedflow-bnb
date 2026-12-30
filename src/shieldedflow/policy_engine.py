"""Fail-closed AI Agent Grant, Confidentiality Mandate & Timelock Policy Guard.

Modeled on NEAR Confidential Agents policy & timelock architecture: enforces mandatory
confidential settlement, per-payout & batch USD caps, slippage ceilings, denylist checks,
and automatic human-approval timelocks before any intent quote executes.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any

BURN_OR_ZERO_ADDRESSES = {
    "0x0000000000000000000000000000000000000000",
    "0x000000000000000000000000000000000000dead",
}


@dataclass(frozen=True)
class AgentGrantPolicy:
    agent_id: str
    max_single_payout_usd: float = 1500.0
    max_batch_usd: float = 5000.0
    timelock_threshold_usd: float = 900.0
    max_spread_bps: float = 150.0
    require_confidential: bool = True
    allowed_origin_chains: tuple[str, ...] = ("bsc",)
    allowed_dest_chains: tuple[str, ...] = ("arb", "base", "near", "sol", "eth", "op")
    denylist_addresses: tuple[str, ...] = (
        "0x0000000000000000000000000000000000000000",
        "0x000000000000000000000000000000000000dead",
        "0xbad0000000000000000000000000000000000bad",
    )


@dataclass
class PayoutIntent:
    payout_id: str
    label: str
    origin_chain: str
    origin_symbol: str
    dest_chain: str
    dest_symbol: str
    amount_usd: float
    recipient: str
    confidentiality: str = "advanced"  # public | basic | advanced | confidential_intents
    quoted_spread_bps: float | None = None
    split_tranches: int = 1


@dataclass
class PolicyVerdict:
    payout_id: str
    verdict: str  # APPROVED | TIMELOCK_HELD | BLOCKED
    checks_passed: list[str] = field(default_factory=list)
    violations: list[dict[str, str]] = field(default_factory=list)
    timelock_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def is_valid_recipient(recipient: str, dest_chain: str) -> bool:
    r = (recipient or "").strip()
    if not r:
        return False
    if dest_chain.lower() in ("bsc", "eth", "arb", "base", "op", "pol"):
        return bool(re.fullmatch(r"0x[a-fA-F0-9]{40}", r))
    if dest_chain.lower() == "near":
        return bool(re.fullmatch(r"[a-z0-9._-]{2,64}", r)) or bool(re.fullmatch(r"0x[a-fA-F0-9]{40}", r))
    if dest_chain.lower() == "sol":
        return bool(re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{32,44}", r))
    return len(r) >= 4


def evaluate_payout(
    payout: PayoutIntent,
    policy: AgentGrantPolicy,
    batch_running_usd: float = 0.0,
) -> PolicyVerdict:
    """Evaluate a single agent payout against all 5 fail-closed governance gates."""
    passed: list[str] = []
    violations: list[dict[str, str]] = []
    timelock_reason: str | None = None

    # Gate 1: CONF-MANDATE-01 (Reject public/non-confidential routes when required)
    conf_norm = (payout.confidentiality or "").lower()
    if policy.require_confidential and conf_norm not in ("basic", "advanced", "confidential_intents", "default_confidential_oct2026"):
        violations.append(
            {
                "rule_id": "CONF-MANDATE-01",
                "severity": "critical",
                "detail": f"Confidential settlement required by agent grant; rejected confidentiality='{payout.confidentiality}'.",
            }
        )
    else:
        passed.append("CONF-MANDATE-01")

    # Gate 2: CAP-LIMIT-02 (Per-payout & cumulative batch USD caps)
    if payout.amount_usd <= 0 or payout.amount_usd > policy.max_single_payout_usd:
        violations.append(
            {
                "rule_id": "CAP-LIMIT-02",
                "severity": "critical",
                "detail": f"Payout ${payout.amount_usd:.2f} exceeds single-payout cap ${policy.max_single_payout_usd:.2f}.",
            }
        )
    elif (batch_running_usd + payout.amount_usd) > policy.max_batch_usd:
        violations.append(
            {
                "rule_id": "CAP-LIMIT-02",
                "severity": "critical",
                "detail": f"Cumulative batch ${batch_running_usd + payout.amount_usd:.2f} exceeds batch cap ${policy.max_batch_usd:.2f}.",
            }
        )
    else:
        passed.append("CAP-LIMIT-02")

    # Gate 3: CHAIN-ALLOW-03 (Origin must be BNB Chain / allowed chains)
    if payout.origin_chain.lower() not in policy.allowed_origin_chains or payout.dest_chain.lower() not in policy.allowed_dest_chains:
        violations.append(
            {
                "rule_id": "CHAIN-ALLOW-03",
                "severity": "high",
                "detail": f"Corridor {payout.origin_chain}->{payout.dest_chain} outside agent grant allowlist.",
            }
        )
    else:
        passed.append("CHAIN-ALLOW-03")

    # Gate 4: ADDR-GUARD-04 (Valid format & not burn/denylisted)
    low_rec = payout.recipient.strip().lower()
    if low_rec in BURN_OR_ZERO_ADDRESSES or low_rec in {a.lower() for a in policy.denylist_addresses}:
        violations.append(
            {
                "rule_id": "ADDR-GUARD-04",
                "severity": "critical",
                "detail": f"Recipient {payout.recipient} matched burn/sanctioned denylist.",
            }
        )
    elif not is_valid_recipient(payout.recipient, payout.dest_chain):
        violations.append(
            {
                "rule_id": "ADDR-GUARD-04",
                "severity": "high",
                "detail": f"Recipient {payout.recipient} is malformed for destination chain '{payout.dest_chain}'.",
            }
        )
    else:
        passed.append("ADDR-GUARD-04")

    # Gate 5: SLIPPAGE-05 (Effective quote spread ceiling)
    if payout.quoted_spread_bps is not None and payout.quoted_spread_bps > policy.max_spread_bps:
        violations.append(
            {
                "rule_id": "SLIPPAGE-05",
                "severity": "high",
                "detail": f"Quoted spread {payout.quoted_spread_bps:.2f} bps exceeds max ceiling {policy.max_spread_bps:.2f} bps.",
            }
        )
    else:
        passed.append("SLIPPAGE-05")

    if violations:
        return PolicyVerdict(payout_id=payout.payout_id, verdict="BLOCKED", checks_passed=passed, violations=violations)

    # Timelock check (if all hard gates passed, high-value payouts enter owner timelock hold)
    if payout.amount_usd >= policy.timelock_threshold_usd:
        timelock_reason = (
            f"Amount ${payout.amount_usd:.2f} >= timelock threshold ${policy.timelock_threshold_usd:.2f}; "
            "held for human treasury owner approval before release."
        )
        return PolicyVerdict(
            payout_id=payout.payout_id,
            verdict="TIMELOCK_HELD",
            checks_passed=passed,
            violations=[],
            timelock_reason=timelock_reason,
        )

    return PolicyVerdict(payout_id=payout.payout_id, verdict="APPROVED", checks_passed=passed, violations=[])
