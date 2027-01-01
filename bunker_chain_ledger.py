import asyncio
import hashlib
import json
import os
import sqlite3
from datetime import datetime, timezone
from fastapi import FastAPI
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel

app = FastAPI(title="Bunker.AI Mirror-Dial Hash-Chain Ledger")
DB_PATH = os.environ.get("LEDGER_DB_PATH", "/data/bunker_chain.db")
subscribers: list[asyncio.Queue] = []

def mirror_dial_tag(seq: int) -> dict:
    """Maps 1..24 onto 00:00..11:11 (inner) and 12:12..23:23 (outer), then rolls cycle."""
    cycle, slot = divmod(seq - 1, 24)
    hh = f"{slot:02d}"
    return {
        "cycle": cycle + 1,
        "ring": "inner" if slot < 12 else "outer",
        "slot": slot,
        "dial_code": f"{hh}:{hh}",
    }

def init_db() -> None:
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS chain_entries (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                dial_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                account_id_hash TEXT NOT NULL,
                device_key_id TEXT NOT NULL,
                ip_asn INTEGER NOT NULL,
                recipient_hash TEXT NOT NULL,
                amount_kes REAL NOT NULL,
                verdict TEXT NOT NULL,
                comparison_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL UNIQUE
            )
            """
        )

init_db()

class ChainEventIn(BaseModel):
    account_id_hash: str
    device_key_id: str
    ip_asn: int
    recipient_hash: str
    amount_kes: float
    verdict: str

def compare_with_all_prior(conn: sqlite3.Connection, ev: ChainEventIn) -> dict:
    rows = conn.execute(
        """
        SELECT device_key_id, ip_asn, recipient_hash, amount_kes
        FROM chain_entries
        WHERE account_id_hash = ?
        ORDER BY seq ASC
        """,
        (ev.account_id_hash,),
    ).fetchall()

    if not rows:
        return {"prior_count": 0, "flags": ["GENESIS_FOR_ACCOUNT"], "prior_max_kes": 0.0}

    seen_devices = {r[0] for r in rows}
    seen_asns = {r[1] for r in rows}
    seen_payees = {r[2] for r in rows}
    prior_max = max(r[3] for r in rows)

    flags: list[str] = []
    if ev.device_key_id not in seen_devices:
        flags.append("NEW_DEVICE_VS_HISTORY")
    if ev.ip_asn not in seen_asns:
        flags.append("NEW_NETWORK_ASN")
    if ev.recipient_hash not in seen_payees:
        flags.append("FIRST_TIME_RECIPIENT")
    if prior_max > 0 and ev.amount_kes > prior_max * 2.5:
        flags.append("AMOUNT_SPIKE_OVER_2_5X_PRIOR_MAX")

    return {
        "prior_count": len(rows),
        "flags": flags or ["MATCHES_HISTORICAL_BASELINE"],
        "prior_max_kes": prior_max,
    }

@app.get("/")
def serve_dashboard() -> FileResponse:
    return FileResponse("static/index.html")

@app.get("/v1/ledger/recent")
def recent_entries(limit: int = 24) -> list[dict]:
    with sqlite3.connect(DB_PATH) as conn:
        rows = conn.execute(
            """
            SELECT seq, dial_json, created_at, account_id_hash, device_key_id,
                   ip_asn, recipient_hash, amount_kes, verdict, comparison_json,
                   prev_hash, entry_hash
            FROM chain_entries
            ORDER BY seq DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [
        {
            "seq": r[0],
            "dial": json.loads(r[1]),
            "created_at": r[2],
            "account_id_hash": r[3],
            "device_key_id": r[4],
            "ip_asn": r[5],
            "recipient_hash": r[6],
            "amount_kes": r[7],
            "verdict": r[8],
            "comparison": json.loads(r[9]),
            "prev_hash": r[10],
            "entry_hash": r[11],
        }
        for r in reversed(rows)
    ]

@app.post("/v1/ledger/append")
async def append_entry(ev: ChainEventIn) -> dict:
    created_at = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(DB_PATH) as conn:
        last = conn.execute(
            "SELECT seq, entry_hash FROM chain_entries ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        next_seq = 1 if not last else last[0] + 1
        prev_hash = "0" * 64 if not last else last[1]
        dial = mirror_dial_tag(next_seq)
        comparison = compare_with_all_prior(conn, ev)

        body = {
            "seq": next_seq,
            "dial": dial,
            "created_at": created_at,
            "account_id_hash": ev.account_id_hash,
            "device_key_id": ev.device_key_id,
            "ip_asn": ev.ip_asn,
            "recipient_hash": ev.recipient_hash,
            "amount_kes": ev.amount_kes,
            "verdict": ev.verdict,
            "comparison": comparison,
            "prev_hash": prev_hash,
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        entry_hash = hashlib.sha256(canonical).hexdigest()
        body["entry_hash"] = entry_hash

        conn.execute(
            """
            INSERT INTO chain_entries (
                seq, dial_json, created_at, account_id_hash, device_key_id,
                ip_asn, recipient_hash, amount_kes, verdict, comparison_json,
                prev_hash, entry_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                next_seq,
                json.dumps(dial),
                created_at,
                ev.account_id_hash,
                ev.device_key_id,
                ev.ip_asn,
                ev.recipient_hash,
                ev.amount_kes,
                ev.verdict,
                json.dumps(comparison),
                prev_hash,
                entry_hash,
            ),
        )

    for q in list(subscribers):
        await q.put(body)
    return body

@app.get("/v1/ledger/verify")
def verify_full_chain() -> dict:
    with sqlite3.connect(DB_PATH) as conn:
        rows = conn.execute(
            """
            SELECT seq, dial_json, created_at, account_id_hash, device_key_id,
                   ip_asn, recipient_hash, amount_kes, verdict, comparison_json,
                   prev_hash, entry_hash
            FROM chain_entries
            ORDER BY seq ASC
            """
        ).fetchall()

    expected_prev = "0" * 64
    for r in rows:
        if r[10] != expected_prev:
            return {"valid": False, "broken_at_seq": r[0], "dial": json.loads(r[1])}
        body = {
            "seq": r[0],
            "dial": json.loads(r[1]),
            "created_at": r[2],
            "account_id_hash": r[3],
            "device_key_id": r[4],
            "ip_asn": r[5],
            "recipient_hash": r[6],
            "amount_kes": r[7],
            "verdict": r[8],
            "comparison": json.loads(r[9]),
            "prev_hash": r[10],
        }
        recomputed = hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        if recomputed != r[11]:
            return {"valid": False, "broken_at_seq": r[0], "dial": json.loads(r[1])}
        expected_prev = r[11]

    return {"valid": True, "entries_checked": len(rows), "head_hash": expected_prev}

@app.get("/v1/ledger/stream")
async def stream_updates() -> StreamingResponse:
    queue: asyncio.Queue = asyncio.Queue()
    subscribers.append(queue)

    async def event_gen():
        try:
            while True:
                item = await queue.get()
                yield f"data: {json.dumps(item)}\n\n"
        finally:
            subscribers.remove(queue)

    return StreamingResponse(event_gen(), media_type="text/event-stream")
