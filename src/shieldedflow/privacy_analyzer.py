"""BscScan On-Chain Metadata Leakage Analyzer & Anti-Correlation Split-Tranche Planner.

Directly addresses NEAR Confidential Intents' documented threat model (Section 7.1):
even when a swap settles confidentially on NEAR's private shard, naive 1:1 round-number
deposits and immediate destination payouts remain linkable via amount + timing correlation.
ShieldedFlow breaks that heuristic with non-uniform split tranches and randomized delay windows.
"""

from __future__ import annotations

import hashlib
import random
from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class TranchePlan:
    tranche_index: int
    amount_usd: float
    share_pct: float
    delay_seconds: int
    fingerprint_entropy_bits: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def plan_anti_correlation_splits(
    total_usd: float,
    *,
    num_tranches: int = 3,
    min_delay_sec: int = 45,
    max_delay_sec: int = 420,
    seed: str = "shieldedflow-bnb",
) -> list[TranchePlan]:
    """Split a round USD payout into non-uniform odd-cent tranches with jittered execution windows."""
    if total_usd <= 0:
        raise ValueError("total_usd must be positive")
    if num_tranches < 1 or num_tranches > 8:
        raise ValueError("num_tranches must be between 1 and 8")

    rng = random.Random(int(hashlib.sha256(f"{seed}:{total_usd:.2f}:{num_tranches}".encode()).hexdigest()[:12], 16))
    if num_tranches == 1:
        return [TranchePlan(1, round(total_usd, 2), 100.0, 0, 2.0)]

    # Generate asymmetric weights so no two tranches share an obvious 50/50 or 33/33/33 split
    weights = [rng.uniform(0.22, 0.58) for _ in range(num_tranches)]
    w_sum = sum(weights)
    raw_cents = [int(round((w / w_sum) * total_usd * 100)) for w in weights]
    # Add odd-cent perturbations to destroy round-$50/$100 fingerprinting, then balance exact total
    for i in range(num_tranches - 1):
        delta = rng.choice([-73, -47, -19, 17, 37, 63])
        if raw_cents[i] + delta >= 1000:  # keep >= $10 per tranche
            raw_cents[i] += delta
    target_cents = int(round(total_usd * 100))
    raw_cents[-1] = target_cents - sum(raw_cents[:-1])
    if raw_cents[-1] < 100:
        # Fallback clean proportional split if total_usd is very small
        base = target_cents // num_tranches
        raw_cents = [base] * num_tranches
        raw_cents[-1] = target_cents - sum(raw_cents[:-1])

    delays = [0]
    cum = 0
    for _ in range(1, num_tranches):
        cum += rng.randint(min_delay_sec, max_delay_sec)
        delays.append(cum)

    plans: list[TranchePlan] = []
    for idx, (cents, delay) in enumerate(zip(raw_cents, delays), start=1):
        amt = round(cents / 100.0, 2)
        pct = round((amt / total_usd) * 100.0, 2)
        # Non-round amounts + random timing delay increase correlation ambiguity
        is_round = (cents % 1000 == 0)
        entropy = round((3.2 if not is_round else 1.1) + (2.4 if delay > 0 else 0.5), 2)
        plans.append(TranchePlan(idx, amt, pct, delay, entropy))
    return plans


def score_onchain_exposure(
    *,
    settlement_mode: str,
    amount_usd: float,
    num_tranches: int = 1,
    has_timing_jitter: bool = False,
) -> dict[str, Any]:
    """Compute a transparent 0-100 BscScan / Cross-Chain Surveillance Exposure Score (lower is more private)."""
    mode = settlement_mode.lower()
    is_round_amount = (int(round(amount_usd * 100)) % 1000 == 0)

    if mode == "public_bridge":
        vectors = {
            "address_graph_linkability": 25,
            "amount_correlation": 25 if is_round_amount else 21,
            "timing_correlation": 20,
            "payroll_graph_exposure": 15,
            "treasury_cadence_leak": 10,
        }
        visible_on_bscscan = [
            "Treasury sender address & full BNB/USDC balance",
            "Exact cross-chain recipient wallet address in bridge calldata",
            "Exact payout amount & token route publicly indexed",
            "Complete vendor/contractor payroll graph across months",
        ]
        shielded_on_near = []
    elif mode in ("basic", "default_confidential_oct2026"):
        vectors = {
            "address_graph_linkability": 6,
            "amount_correlation": 16 if (num_tranches == 1 and is_round_amount) else (8 if num_tranches == 1 else 3),
            "timing_correlation": 14 if not has_timing_jitter else 4,
            "payroll_graph_exposure": 4,
            "treasury_cadence_leak": 4,
        }
        visible_on_bscscan = [
            "Origin deposit to single-use 1Click deposit address on BSC",
            "Separate destination fill transaction (if exiting to public chain)",
        ]
        shielded_on_near = [
            "Swap execution & solver matching shielded on NEAR private shard (intents.far)",
            "Cross-chain address link removed from public NEAR mainnet ledger",
            "Intermediate routing & counterparty identity hidden from BscScan",
        ]
    elif mode == "advanced_split":
        vectors = {
            "address_graph_linkability": 3,
            "amount_correlation": 3 if num_tranches >= 3 else 6,
            "timing_correlation": 3 if has_timing_jitter else 8,
            "payroll_graph_exposure": 2,
            "treasury_cadence_leak": 2,
        }
        visible_on_bscscan = [
            f"{num_tranches} fragmented odd-cent deposits across jittered time windows (no round-number match)",
        ]
        shielded_on_near = [
            "NEAR Confidential Intents private shard settlement",
            "Amount-correlation heuristic broken via odd-cent non-uniform split tranches",
            "Timing-correlation heuristic broken via randomized multi-minute jitter windows",
            "Complete separation of BNB Chain treasury graph from destination contractor wallets",
        ]
    else:  # confidential_intents (native internal settlement on intents.far)
        vectors = {
            "address_graph_linkability": 1,
            "amount_correlation": 1,
            "timing_correlation": 2,
            "payroll_graph_exposure": 1,
            "treasury_cadence_leak": 1,
        }
        visible_on_bscscan = [
            "Only one-time treasury funding deposit into Confidential Intents (zero per-payout public tx!)",
        ]
        shielded_on_near = [
            "End-to-end internal settlement inside Confidential Intents private shard (intents.far)",
            "Zero destination chain public payout linkability",
            "Private balances readable only via ERC-191 / NEP-413 User-Session proof",
        ]

    total_score = sum(vectors.values())
    grade = "MINIMAL" if total_score <= 15 else ("LOW" if total_score <= 35 else ("MODERATE" if total_score <= 60 else "HIGH_LEAKAGE"))
    return {
        "settlement_mode": mode,
        "exposure_score_0_to_100": total_score,
        "privacy_protection_pct": 100 - total_score,
        "risk_grade": grade,
        "vectors": vectors,
        "visible_on_bscscan": visible_on_bscscan,
        "shielded_by_near_confidential_intents": shielded_on_near,
    }
