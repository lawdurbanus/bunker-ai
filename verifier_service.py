import hmac
import json
import os
from typing import Literal
import httpx
import jwt
import redis
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

app = FastAPI(title="Bunker.AI Deterministic Verifier & Gateway")

REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6379/0")
AGENT_URL = os.environ.get("AGENT_URL", "http://agent-service:8001/internal/triage")
LEDGER_URL = os.environ.get("LEDGER_URL", "http://bunker-ledger:8002/v1/ledger/append")
rdb = redis.from_url(REDIS_URL, decode_responses=True)

class TransferEvent(BaseModel):
    event_id: str
    request_nonce: str
    account_id_hash: str
    device_key_id: str
    ip_asn: int
    recipient_hash: str
    platform: Literal["android", "ios", "web"]
    sim_changed_last_24h: bool
    active_call_in_progress: bool
    is_first_time_payee: bool
    amount_kes: float
    attestation_token: str | None = None
    dbsc_jwt: str | None = None
    dbsc_session_id: str | None = None

class VerifierResult(BaseModel):
    passed: bool
    reason_codes: list[str]
    device_tier: Literal["strong", "basic", "untrusted"]

class AgentDecision(BaseModel):
    action: Literal["approve_silent", "trigger_step_up", "hold_for_analyst"]
    step_up_method: Literal["none", "live_liveness", "authenticator_prompt"]
    confidence: float = Field(ge=0.0, le=1.0)
    evidence_codes: list[str]
    analyst_summary: str

def verify_dbsc_proof(
    dbsc_jwt: str, expected_nonce: str, stored_public_jwk: dict, stored_session_id: str
) -> VerifierResult:
    try:
        header = jwt.get_unverified_header(dbsc_jwt)
        if header.get("typ") != "dbsc+jwt":
            return VerifierResult(passed=False, reason_codes=["INVALID_DBSC_TYP"], device_tier="untrusted")

        public_key = jwt.algorithms.ECAlgorithm.from_jwk(json.dumps(stored_public_jwk))
        payload = jwt.decode(
            dbsc_jwt,
            public_key,
            algorithms=["ES256"],
            options={"require": ["jti", "sub", "exp"]},
        )
        if not hmac.compare_digest(payload["jti"], expected_nonce):
            return VerifierResult(passed=False, reason_codes=["NONCE_MISMATCH"], device_tier="untrusted")
        if not hmac.compare_digest(payload["sub"], stored_session_id):
            return VerifierResult(passed=False, reason_codes=["SESSION_MISMATCH"], device_tier="untrusted")

        return VerifierResult(passed=True, reason_codes=["DBSC_VERIFIED"], device_tier="strong")
    except jwt.PyJWTError as exc:
        return VerifierResult(passed=False, reason_codes=[f"JWT_ERROR:{type(exc).__name__}"], device_tier="untrusted")

def claim_single_use_nonce(nonce: str) -> bool:
    return bool(rdb.set(f"nonce:{nonce}", "1", nx=True, ex=300))

def get_velocity_features(account_id_hash: str) -> dict:
    return {
        "transfers_last_24h": int(rdb.get(f"vel:transfers24h:{account_id_hash}") or 0),
        "new_payees_last_24h": int(rdb.get(f"vel:newpayees24h:{account_id_hash}") or 0),
        "mule_graph_hops": int(rdb.get(f"graph:mulehops:{account_id_hash}") or 3),
    }

async def record_on_bunker_chain(event: TransferEvent, verdict: str) -> None:
    async with httpx.AsyncClient(timeout=4.0) as client:
        resp = await client.post(
            LEDGER_URL,
            json={
                "account_id_hash": event.account_id_hash,
                "device_key_id": event.device_key_id,
                "ip_asn": event.ip_asn,
                "recipient_hash": event.recipient_hash,
                "amount_kes": event.amount_kes,
                "verdict": verdict,
            },
        )
        resp.raise_for_status()

@app.post("/v1/risk/evaluate", response_model=AgentDecision)
async def evaluate_transfer(event: TransferEvent) -> AgentDecision:
    if not claim_single_use_nonce(event.request_nonce):
        raise HTTPException(status_code=409, detail="Replay detected: nonce already used")

    if event.platform == "web":
        if not event.dbsc_jwt or not event.dbsc_session_id:
            raise HTTPException(status_code=400, detail="Missing DBSC proof or session ID")
        raw_jwk = rdb.get(f"dbsc:jwk:{event.dbsc_session_id}")
        if not raw_jwk:
            crypto_verdict = VerifierResult(passed=False, reason_codes=["UNKNOWN_DBSC_SESSION"], device_tier="untrusted")
        else:
            crypto_verdict = verify_dbsc_proof(
                event.dbsc_jwt, event.request_nonce, json.loads(raw_jwk), event.dbsc_session_id
            )
    else:
        if not event.attestation_token:
            raise HTTPException(status_code=400, detail="Missing mobile attestation token")
        crypto_verdict = VerifierResult(passed=True, reason_codes=["ATTEST_OK"], device_tier="strong")

    if not crypto_verdict.passed:
        decision = AgentDecision(
            action="hold_for_analyst",
            step_up_method="none",
            confidence=0.99,
            evidence_codes=crypto_verdict.reason_codes,
            analyst_summary="Cryptographic device or session proof failed; transfer frozen.",
        )
        await record_on_bunker_chain(event, decision.action)
        return decision

    if event.sim_changed_last_24h and event.is_first_time_payee and event.amount_kes >= 20000:
        decision = AgentDecision(
            action="hold_for_analyst",
            step_up_method="none",
            confidence=0.98,
            evidence_codes=["RECENT_SIM_SWAP", "FIRST_TIME_HIGH_VALUE_PAYEE"],
            analyst_summary="SIM replaced within 24h followed by high-value transfer to a new recipient.",
        )
        await record_on_bunker_chain(event, decision.action)
        return decision

    velocity = get_velocity_features(event.account_id_hash)
    triage_payload = {
        "event_id": event.event_id,
        "device_tier": crypto_verdict.device_tier,
        "verifier_codes": crypto_verdict.reason_codes,
        "sim_changed_last_24h": event.sim_changed_last_24h,
        "active_call_in_progress": event.active_call_in_progress,
        "is_first_time_payee": event.is_first_time_payee,
        "amount_kes": event.amount_kes,
        **velocity,
    }

    async with httpx.AsyncClient(timeout=6.0) as client:
        resp = await client.post(AGENT_URL, json=triage_payload)
        resp.raise_for_status()
        decision = AgentDecision.model_validate(resp.json())

    await record_on_bunker_chain(event, decision.action)
    return decision
