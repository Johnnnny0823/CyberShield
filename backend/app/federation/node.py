"""Aggregation node (P2). Holds ONLY its own shares; publishes only its local sum once every listed
participant has submitted. Run as a separate service: `uvicorn app.federation.node:app --port 8100`.

Prototype auth: one bearer token for submitting parties and one for the reconstructor (T20: production
needs per-party identities / mTLS). Values are never logged.
"""

import hmac
import os
import threading
from dataclasses import dataclass, field

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from app.federation.sharing import Q, add_vectors


class NodeError(Exception):
    def __init__(self, code: int, msg: str):
        super().__init__(msg)
        self.code = code


@dataclass
class RoundState:
    participants: set[str]
    dims: int
    q: int
    sum: list[int]
    received: set[str] = field(default_factory=set)
    nonces: set[str] = field(default_factory=set)
    bytes_received: int = 0


class NodeState:
    """Transport-independent node logic (used by the HTTP app and by in-process simulation)."""

    def __init__(self, node_id: str):
        self.node_id = node_id
        self.rounds: dict[str, RoundState] = {}
        self.lock = threading.Lock()

    def open_round(self, rid: str, participants: list[str], dims: int, q: int = Q) -> None:
        with self.lock:
            if rid in self.rounds:
                raise NodeError(409, "round already open")
            if len(set(participants)) != len(participants) or dims < 1:
                raise NodeError(422, "invalid round parameters")
            self.rounds[rid] = RoundState(set(participants), dims, q, [0] * dims)

    def submit(self, rid: str, participant: str, nonce: str, vector: list[int], wire_bytes: int = 0) -> None:
        with self.lock:
            r = self.rounds.get(rid)
            if r is None:
                raise NodeError(404, "unknown round")
            if participant not in r.participants:
                raise NodeError(403, "participant not in round")
            if participant in r.received or nonce in r.nonces:
                raise NodeError(409, "duplicate or replayed submission")
            if len(vector) != r.dims or any((not isinstance(v, int)) or v < 0 or v >= r.q for v in vector):
                raise NodeError(422, "share vector malformed")
            r.sum = add_vectors(r.sum, vector, r.q)
            r.received.add(participant)
            r.nonces.add(nonce)
            r.bytes_received += wire_bytes

    def local_sum(self, rid: str) -> list[int]:
        with self.lock:
            r = self.rounds.get(rid)
            if r is None:
                raise NodeError(404, "unknown round")
            missing = r.participants - r.received
            if missing:
                raise NodeError(409, f"{len(missing)} participant(s) missing")
            return list(r.sum)

    def stats(self, rid: str) -> dict:
        r = self.rounds.get(rid)
        if r is None:
            raise NodeError(404, "unknown round")
        return {"received": len(r.received), "expected": len(r.participants), "bytes_received": r.bytes_received}

    def close(self, rid: str) -> None:
        with self.lock:
            self.rounds.pop(rid, None)


# ------------------------------------------------------------------ HTTP service
class OpenIn(BaseModel):
    participants: list[str] = Field(min_length=1, max_length=1000)
    dims: int = Field(ge=1, le=10000)
    q: int = Q


class ShareIn(BaseModel):
    participant: str = Field(min_length=1, max_length=100)
    nonce: str = Field(min_length=16, max_length=64)
    vector: list[int] = Field(max_length=10000)


def _check(token: str | None, expected_env: str) -> None:
    expected = os.environ.get(expected_env, "")
    got = (token or "").removeprefix("Bearer ")
    if not expected or not hmac.compare_digest(got, expected):
        raise HTTPException(401, "unauthorized")


def create_node_app(node_id: str | None = None) -> FastAPI:
    state = NodeState(node_id or os.environ.get("CS_NODE_ID", "node"))
    app = FastAPI(title=f"CyberShield aggregation node {state.node_id}", docs_url=None, redoc_url=None)

    def wrap(fn):
        try:
            return fn()
        except NodeError as e:
            raise HTTPException(e.code, str(e)) from e

    @app.get("/healthz")
    def health():
        return {"status": "ok", "node": state.node_id}

    @app.post("/rounds/{rid}/open")
    def open_round(rid: str, body: OpenIn, authorization: str | None = Header(None)):
        _check(authorization, "CS_NODE_COORDINATOR_TOKEN")
        wrap(lambda: state.open_round(rid, body.participants, body.dims, body.q))
        return {"ok": True}

    @app.post("/rounds/{rid}/shares")
    def submit(
        rid: str, body: ShareIn, authorization: str | None = Header(None), content_length: int | None = Header(None)
    ):
        _check(authorization, "CS_NODE_CLIENT_TOKEN")
        wrap(lambda: state.submit(rid, body.participant, body.nonce, body.vector, content_length or 0))
        return {"ok": True}

    @app.get("/rounds/{rid}/sum")
    def local_sum(rid: str, authorization: str | None = Header(None)):
        _check(authorization, "CS_NODE_COORDINATOR_TOKEN")
        return {"node": state.node_id, "sum": wrap(lambda: state.local_sum(rid))}

    @app.get("/rounds/{rid}/stats")
    def stats(rid: str, authorization: str | None = Header(None)):
        _check(authorization, "CS_NODE_COORDINATOR_TOKEN")
        return wrap(lambda: state.stats(rid))

    @app.delete("/rounds/{rid}")
    def close(rid: str, authorization: str | None = Header(None)):
        _check(authorization, "CS_NODE_COORDINATOR_TOKEN")
        state.close(rid)
        return {"ok": True}

    return app


app = create_node_app()
