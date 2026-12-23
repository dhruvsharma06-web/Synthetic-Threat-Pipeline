"""Scoring service (CONTRACT C5, PRD "Live scoring").

  GET  /health      liveness + whether a model is loaded (always open)
  GET  /model       the model card
  GET  /data-card   the data card
  POST /score       {"events": [ <common-schema event>, ... ], "since": ts?} -> per-window alerts
  GET  /alerts      recent flagged windows, newest first (the dashboard polls this)
  GET  /stats       totals over the recent windows

Run: uvicorn pipeline.api:app --port 8000
Env: MODEL_DIR, DATA_DIR, API_READ_KEY, API_WRITE_KEY, CORS_ORIGINS
"""
import json
import os
import secrets
import threading
from collections import Counter, OrderedDict
from datetime import datetime
from ipaddress import ip_address
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import AfterValidator, BaseModel, Field

from pipeline import dataset, scorer
from pipeline.parsers.base import MAX_PAYLOAD

MAX_EVENTS = 20_000
MAX_WINDOWS = 5_000
_WINDOWS = OrderedDict()  # (src_ip, window, window_end) -> alert, oldest update first. Live feed, not a database.
_LOCK = threading.Lock()  # FastAPI runs these endpoints in a thread pool

app = FastAPI(title="Synthetic Threat Pipeline — scorer", version="2")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in
                   os.getenv("CORS_ORIGINS", "http://localhost:8081,http://localhost:5173").split(",") if o.strip()],
    allow_methods=["GET"],  # browsers only read; the worker is not a browser
    allow_headers=["X-API-Key"],
)


def _require(*env_names):
    def check(x_api_key: Annotated[str | None, Header()] = None):
        if not os.getenv(env_names[0]):
            return  # this access is not locked (local development)
        given = (x_api_key or "").encode()
        keys = [k.encode() for n in env_names if (k := os.getenv(n))]
        if not any([secrets.compare_digest(given, k) for k in keys]):
            raise HTTPException(401, "missing or wrong X-API-Key")
    return Depends(check)


READ, WRITE = _require("API_READ_KEY", "API_WRITE_KEY"), _require("API_WRITE_KEY")


@app.middleware("http")
async def _check_key_before_body(request, call_next):
    """FastAPI reads the whole body before it checks the key, so a stranger could fill the memory."""
    if request.method == "POST" and (key := os.getenv("API_WRITE_KEY")):
        if not secrets.compare_digest(request.headers.get("x-api-key", "").encode(), key.encode()):
            return JSONResponse({"detail": "missing or wrong X-API-Key"}, 401)
    return await call_next(request)


def _timestamp(v):
    if datetime.fromisoformat(v.replace("Z", "+00:00")).tzinfo is None:
        raise ValueError("timestamp needs a timezone")
    return v


def _ip(v):
    return str(ip_address(v))


def _same_spelling(v):
    """The stored form of an address, so 2001:0db8::1 finds 2001:db8::1."""
    try:
        return _ip(v)
    except ValueError:
        return v


Timestamp = Annotated[str, Field(max_length=40), AfterValidator(_timestamp)]


class Event(BaseModel):
    ts: Timestamp
    src_ip: Annotated[str, AfterValidator(_ip)]
    service: Literal["ssh", "ftp", "http"]
    event: Literal["login_fail", "login_ok", "command", "request", "upload", "download", "connection"]
    source: str | None = Field(None, max_length=40)
    dst_port: int | None = Field(None, ge=0, le=65535)
    username: str | None = Field(None, max_length=MAX_PAYLOAD)
    password_hash: str | None = Field(None, max_length=64)
    status_code: int | None = Field(None, ge=0, le=999)
    payload: str | None = Field(None, max_length=MAX_PAYLOAD)
    encoded_chars: int | None = Field(None, ge=0)


class ScoreRequest(BaseModel):
    events: list[Event] = Field(max_length=MAX_EVENTS)
    since: Timestamp | None = None


def _card(folder, name, missing):
    try:
        with open(os.path.join(folder, name), encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {"status": missing}


@app.get("/health")
def health():
    b = scorer.load_model()
    return {"status": "ok", "model_loaded": b is not None, "model_kind": b["kind"] if b else None,
            "model_version": b.get("version") if b else None}


@app.get("/model", dependencies=[READ])
def model():
    return _card(scorer.model_dir_path(), "model_card.json", "no_model")


@app.get("/data-card", dependencies=[READ])
def data_card():
    return _card(os.path.join(dataset.ROOT, dataset._cfg()[1]), "data_card.json", "no_data_card")


@app.post("/score", dependencies=[WRITE])
def score(req: ScoreRequest):
    if scorer.load_model() is None:
        raise HTTPException(503, "no trained model — run `make train`")
    alerts = scorer.score_events([e.model_dump() for e in req.events], since=req.since)
    with _LOCK:
        for a in alerts:
            key = (a["src_ip"], a["window"], a["window_end"])
            _WINDOWS[key] = a
            _WINDOWS.move_to_end(key)
        while len(_WINDOWS) > MAX_WINDOWS:
            _WINDOWS.popitem(last=False)
    return {"scored": len(alerts), "flagged": sum(a["prediction"] for a in alerts), "alerts": alerts}


@app.get("/alerts", dependencies=[READ])
def alerts(limit: Annotated[int, Query(ge=1, le=500)] = 50, include_normal: bool = False,
           src_ip: Annotated[str | None, Query(max_length=45)] = None):
    with _LOCK:
        recent = list(_WINDOWS.values())
    if src_ip is not None:
        src_ip = _same_spelling(src_ip)
        recent = [a for a in recent if a["src_ip"] == src_ip]
    return {"alerts": [a for a in reversed(recent) if include_normal or a["prediction"]][:limit]}


@app.get("/stats", dependencies=[READ])
def stats():
    with _LOCK:
        recent = list(_WINDOWS.values())
    flagged = [a for a in recent if a["prediction"]]
    return {"windows": len(recent), "flagged": len(flagged), "normal": len(recent) - len(flagged),
            "by_type": dict(Counter(a["attack_type"] or "unknown" for a in flagged)),
            "by_severity": dict(Counter(a["severity"] for a in flagged))}
