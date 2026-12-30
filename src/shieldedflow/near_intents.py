"""Live NEAR Confidential Intents 1Click API & intents.near RPC client."""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from .crypto_utils import DEFAULT_PRODUCTION_SALT_HEX, sign_erc191_empty_intent

ONECLICK_BASE_URL = "https://1click.chaindefuser.com"
NEAR_MAINNET_RPC = "https://rpc.mainnet.near.org"


class NearIntentsError(RuntimeError):
    """Raised when a NEAR Confidential Intents API call fails."""


@dataclass
class NearIntentsConfig:
    base_url: str = ONECLICK_BASE_URL
    near_rpc_url: str = NEAR_MAINNET_RPC
    partner_api_key: str | None = None
    timeout_seconds: float = 20.0

    @classmethod
    def from_env(cls, env_file: str | Path | None = None) -> "NearIntentsConfig":
        loaded: dict[str, str] = {}
        p = Path(env_file).expanduser() if env_file else Path("~/.config/near-intents.env").expanduser()
        if p.is_file():
            for line in p.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    loaded[k.strip()] = v.strip()
        api_key = os.environ.get("NEAR_INTENTS_API_KEY") or loaded.get("NEAR_INTENTS_API_KEY") or None
        return cls(partner_api_key=api_key)


class NearIntentsClient:
    """Client for NEAR Confidential Intents (1Click Swap API + User-Session Auth + intents.near RPC)."""

    def __init__(self, config: NearIntentsConfig | None = None, http_client: httpx.Client | None = None) -> None:
        self.config = config or NearIntentsConfig.from_env()
        self._owns_http = http_client is None
        self._http = http_client or httpx.Client(timeout=self.config.timeout_seconds, headers={"User-Agent": "ShieldedFlow-BNB/0.1"})
        self.user_access_token: str | None = None
        self.user_refresh_token: str | None = None
        self.authenticated_signer_id: str | None = None
        self.call_log: list[dict[str, Any]] = []

    def close(self) -> None:
        if self._owns_http:
            self._http.close()

    def __enter__(self) -> "NearIntentsClient":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def fetch_current_salt(self) -> dict[str, Any]:
        """Query live current_salt from intents.near on NEAR Mainnet RPC."""
        t0 = time.perf_counter()
        try:
            resp = self._http.post(
                self.config.near_rpc_url,
                json={
                    "jsonrpc": "2.0",
                    "id": "salt",
                    "method": "query",
                    "params": {
                        "request_type": "call_function",
                        "finality": "final",
                        "account_id": "intents.near",
                        "method_name": "current_salt",
                        "args_base64": "e30=",
                    },
                },
            )
            resp.raise_for_status()
            data = resp.json()
            raw_bytes = bytes(data["result"]["result"]).decode("utf-8")
            salt_hex = json.loads(raw_bytes)
            block_height = data["result"].get("block_height")
            ms = int((time.perf_counter() - t0) * 1000)
            self.call_log.append({"endpoint": "near_rpc:intents.near.current_salt", "status": 200, "latency_ms": ms})
            return {"salt_hex": salt_hex, "block_height": block_height, "source": "live_near_rpc", "latency_ms": ms}
        except Exception:
            return {"salt_hex": DEFAULT_PRODUCTION_SALT_HEX, "block_height": None, "source": "fallback", "latency_ms": 0}

    def authenticate_erc191(self, private_key: bytes | str | None = None, salt_hex: str | None = None) -> dict[str, Any]:
        """Authenticate an EVM wallet via ERC-191 empty intent to mint a live Confidential Intents User-Session JWT."""
        salt_info = {"salt_hex": salt_hex} if salt_hex else self.fetch_current_salt()
        signed_bundle = sign_erc191_empty_intent(private_key=private_key, salt_hex=salt_info["salt_hex"])
        t0 = time.perf_counter()
        resp = self._http.post(
            f"{self.config.base_url}/v0/auth/authenticate",
            json={"signedData": signed_bundle["signedData"]},
        )
        ms = int((time.perf_counter() - t0) * 1000)
        self.call_log.append({"endpoint": "POST /v0/auth/authenticate", "status": resp.status_code, "latency_ms": ms})
        if resp.status_code >= 400:
            raise NearIntentsError(f"Auth failed ({resp.status_code}): {resp.text[:300]}")
        data = resp.json()
        self.user_access_token = data["accessToken"]
        self.user_refresh_token = data.get("refreshToken")
        self.authenticated_signer_id = signed_bundle["signer_id"]
        return {
            "signer_id": signed_bundle["signer_id"],
            "address": signed_bundle["address"],
            "standard": "erc191",
            "verifying_contract": "intents.near",
            "salt_hex": salt_info["salt_hex"],
            "near_block_height": salt_info.get("block_height"),
            "expires_in_seconds": data.get("expiresIn"),
            "refresh_expires_in_seconds": data.get("refreshExpiresIn"),
            "latency_ms": ms,
        }

    def refresh_user_session(self) -> dict[str, Any]:
        if not self.user_refresh_token:
            raise NearIntentsError("No refresh_token available; call authenticate_erc191 first")
        t0 = time.perf_counter()
        resp = self._http.post(
            f"{self.config.base_url}/v0/auth/refresh",
            json={"refreshToken": self.user_refresh_token},
        )
        ms = int((time.perf_counter() - t0) * 1000)
        self.call_log.append({"endpoint": "POST /v0/auth/refresh", "status": resp.status_code, "latency_ms": ms})
        if resp.status_code >= 400:
            raise NearIntentsError(f"Refresh failed ({resp.status_code}): {resp.text[:240]}")
        data = resp.json()
        self.user_access_token = data["accessToken"]
        return {"refreshed": True, "expires_in_seconds": data.get("expiresIn"), "latency_ms": ms}

    def get_confidential_balances(self) -> dict[str, Any]:
        """Read authenticated user's private Confidential Intents balances (GET /v0/account/balances)."""
        if not self.user_access_token:
            raise NearIntentsError("User-Session required; call authenticate_erc191 first")
        t0 = time.perf_counter()
        resp = self._http.get(
            f"{self.config.base_url}/v0/account/balances",
            headers={"Authorization": f"Bearer {self.user_access_token}"},
        )
        ms = int((time.perf_counter() - t0) * 1000)
        self.call_log.append({"endpoint": "GET /v0/account/balances", "status": resp.status_code, "latency_ms": ms})
        if resp.status_code >= 400:
            raise NearIntentsError(f"Balances failed ({resp.status_code}): {resp.text[:240]}")
        data = resp.json()
        return {"signer_id": self.authenticated_signer_id, "balances": data.get("balances", []), "latency_ms": ms}

    def list_tokens(self, blockchain: str | None = None, exclude_deprecated: bool = True) -> list[dict[str, Any]]:
        t0 = time.perf_counter()
        resp = self._http.get(f"{self.config.base_url}/v0/tokens")
        ms = int((time.perf_counter() - t0) * 1000)
        self.call_log.append({"endpoint": "GET /v0/tokens", "status": resp.status_code, "latency_ms": ms})
        resp.raise_for_status()
        tokens = resp.json()
        out = []
        for t in tokens:
            if exclude_deprecated and "DEPRECATED" in str(t.get("symbol", "")).upper():
                continue
            if blockchain and str(t.get("blockchain", "")).lower() != blockchain.lower():
                continue
            out.append(t)
        return out

    def request_quote(
        self,
        *,
        origin_asset: str,
        destination_asset: str,
        amount_base_units: str,
        refund_to: str,
        recipient: str,
        deposit_type: str = "ORIGIN_CHAIN",
        recipient_type: str = "DESTINATION_CHAIN",
        refund_type: str = "ORIGIN_CHAIN",
        slippage_bps: int = 100,
        confidentiality: str | None = None,
        dry: bool = True,
        deadline_minutes: int = 20,
    ) -> dict[str, Any]:
        """Request a live quote from NEAR Intents 1Click Swap API.

        Since Oct 27, 2026, default 1Click quotes settle confidentially on NEAR's private shard.
        When a Partner X-API-Key is configured, explicit `confidentiality` (`basic` / `advanced`)
        and `CONFIDENTIAL_INTENTS` recipient/deposit modes are sent directly.
        """
        deadline = (datetime.now(timezone.utc) + timedelta(minutes=deadline_minutes)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        body: dict[str, Any] = {
            "dry": dry,
            "swapType": "EXACT_INPUT",
            "slippageTolerance": slippage_bps,
            "originAsset": origin_asset,
            "depositType": deposit_type,
            "destinationAsset": destination_asset,
            "amount": str(amount_base_units),
            "refundTo": refund_to,
            "refundType": refund_type,
            "recipient": recipient,
            "recipientType": recipient_type,
            "deadline": deadline,
        }
        headers: dict[str, str] = {}
        explicit_conf_sent = False
        if self.config.partner_api_key:
            headers["X-API-Key"] = self.config.partner_api_key
            if confidentiality:
                body["confidentiality"] = confidentiality.lower()
                explicit_conf_sent = True
        elif confidentiality and confidentiality.lower() == "public":
            body["confidentiality"] = "public"
            explicit_conf_sent = True

        t0 = time.perf_counter()
        resp = self._http.post(f"{self.config.base_url}/v0/quote", json=body, headers=headers)
        ms = int((time.perf_counter() - t0) * 1000)
        self.call_log.append({"endpoint": "POST /v0/quote", "status": resp.status_code, "latency_ms": ms})
        if resp.status_code >= 400:
            raise NearIntentsError(f"Quote failed ({resp.status_code}): {resp.text[:300]}")
        raw = resp.json()
        q = raw.get("quote") or {}
        in_usd = float(q.get("amountInUsd") or 0.0)
        out_usd = float(q.get("amountOutUsd") or 0.0)
        spread_bps = round(((in_usd - out_usd) / in_usd) * 10_000, 2) if in_usd > 0 else 0.0
        return {
            "origin_asset": origin_asset,
            "destination_asset": destination_asset,
            "amount_in_formatted": q.get("amountInFormatted"),
            "amount_in_usd": round(in_usd, 4),
            "amount_out_formatted": q.get("amountOutFormatted"),
            "amount_out_usd": round(out_usd, 4),
            "effective_spread_bps": spread_bps,
            "time_estimate_seconds": q.get("timeEstimate"),
            "deposit_type": deposit_type,
            "recipient_type": recipient_type,
            "confidentiality_mode": (confidentiality.lower() if explicit_conf_sent else "default_confidential_oct2026"),
            "partner_auth_used": bool(self.config.partner_api_key),
            "dry": dry,
            "latency_ms": ms,
            "timestamp": raw.get("timestamp"),
        }
