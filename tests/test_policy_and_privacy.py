from shieldedflow.policy_engine import AgentGrantPolicy, PayoutIntent, evaluate_payout
from shieldedflow.privacy_analyzer import plan_anti_correlation_splits, score_onchain_exposure


def test_policy_approves_compliant_confidential_payout():
    pol = AgentGrantPolicy(agent_id="a1")
    p = PayoutIntent("P1", "Vendor", "bsc", "USDC", "arb", "USDC", 400.0, "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045", "advanced", 8.5)
    v = evaluate_payout(p, pol)
    assert v.verdict == "APPROVED"
    assert len(v.violations) == 0


def test_policy_blocks_public_non_confidential_route_fail_closed():
    pol = AgentGrantPolicy(agent_id="a1", require_confidential=True)
    p = PayoutIntent("P2", "Leak", "bsc", "USDC", "arb", "USDC", 200.0, "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045", "public", 4.0)
    v = evaluate_payout(p, pol)
    assert v.verdict == "BLOCKED"
    assert any(x["rule_id"] == "CONF-MANDATE-01" for x in v.violations)


def test_policy_triggers_timelock_above_threshold():
    pol = AgentGrantPolicy(agent_id="a1", timelock_threshold_usd=900.0, max_single_payout_usd=1500.0)
    p = PayoutIntent("P3", "Agency", "bsc", "USDC", "arb", "USDC", 1200.0, "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045", "advanced", 12.0)
    v = evaluate_payout(p, pol)
    assert v.verdict == "TIMELOCK_HELD"
    assert v.timelock_reason is not None


def test_policy_blocks_burn_address_and_cap_and_excess_spread():
    pol = AgentGrantPolicy(agent_id="a1", max_single_payout_usd=1000.0, max_spread_bps=100.0)
    p = PayoutIntent("P4", "Bad", "bsc", "USDT", "base", "USDC", 1800.0, "0x000000000000000000000000000000000000dEaD", "advanced", 220.0)
    v = evaluate_payout(p, pol)
    assert v.verdict == "BLOCKED"
    rules = {x["rule_id"] for x in v.violations}
    assert {"CAP-LIMIT-02", "ADDR-GUARD-04", "SLIPPAGE-05"}.issubset(rules)


def test_anti_correlation_splits_sum_exact_and_jittered():
    splits = plan_anti_correlation_splits(1200.0, num_tranches=3, seed="test-seed")
    assert len(splits) == 3
    assert round(sum(s.amount_usd for s in splits), 2) == 1200.0
    assert splits[0].delay_seconds == 0
    assert splits[2].delay_seconds > splits[1].delay_seconds > 0
    # Ensure tranches are not naive equal thirds
    assert len({s.amount_usd for s in splits}) >= 2


def test_exposure_score_monotonically_improves_with_confidential_split():
    pub = score_onchain_exposure(settlement_mode="public_bridge", amount_usd=1200.0)
    basic = score_onchain_exposure(settlement_mode="basic", amount_usd=1200.0)
    adv = score_onchain_exposure(settlement_mode="advanced_split", amount_usd=1200.0, num_tranches=3, has_timing_jitter=True)
    native = score_onchain_exposure(settlement_mode="confidential_intents", amount_usd=1200.0, has_timing_jitter=True)
    assert pub["exposure_score_0_to_100"] > basic["exposure_score_0_to_100"] > adv["exposure_score_0_to_100"] > native["exposure_score_0_to_100"]
