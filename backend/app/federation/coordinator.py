"""Federated threat-statistics round (P2, F9, H5/H6).

SIMULATION NOTICE: in this prototype the per-company client and the coordinator run in the same program,
so this program can see every opted-in tenant's local counts. It validates protocol correctness and cost
only. In a real deployment each company runs `client_submit` in its own environment; the coordinator only
opens rounds and reconstructs totals from node sums.
"""

import json
import os
import secrets
import time
from dataclasses import dataclass
from datetime import datetime

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import bind_tenant
from app.federation.node import NodeError, NodeState
from app.federation.sharing import ParameterError, Q, check_params, reconstruct_vector, share_vector
from app.findings_service import apply_rank, is_known_exploited
from app.models import Asset, FederationRound, FederationSubmission, Finding, Tenant, now

CATEGORY_VERSION = "threat-categories-v1"
CATEGORIES = ["phishing", "malicious_url", "credential_exposure", "supply_chain", "ai_tool_risk", "code_vuln"]
BOUND = 1_000_000  # per party per dimension (B)


def categorize(f: Finding) -> str | None:
    r, mod = f.rule_id, f.source_module
    if mod == "message_url":
        return "malicious_url" if r.startswith(("URL-", "INTEL-")) else "phishing"
    if r.startswith(("CS-SECRET", "GITLEAKS-", "SKILL-SECRET", "MCP-PLAINTEXT-SECRET")):
        return "credential_exposure"
    if r.startswith(("CS-DEP", "INTEL-PACKAGE", "MCP-UNPINNED", "MCP-INTEL", "SKILL-UNPINNED")) or mod == "dependency":
        return "supply_chain"
    if mod in ("skill_audit", "mcp_audit"):
        return "ai_tool_risk"
    if mod == "code_scan":
        return "code_vuln" if f.category == "security" else None
    return None


def local_vector(db: Session, tenant_id, start: datetime, end: datetime) -> list[int]:
    """Counts per category + 'affected' indicator bits (count>0). Length 2*C."""
    bind_tenant(db, tenant_id)
    fs = db.scalars(
        select(Finding).where(
            Finding.tenant_id == tenant_id,
            Finding.created_at >= start,
            Finding.created_at < end,
            Finding.status != "false_positive",
        )
    ).all()
    counts = [0] * len(CATEGORIES)
    for f in fs:
        c = categorize(f)
        if c:
            counts[CATEGORIES.index(c)] += 1
    return counts + [1 if c > 0 else 0 for c in counts]


# ------------------------------------------------------------------ node transports
class LocalNodeClient:
    """In-process node (simulated trust domain: same process, labeled as such)."""

    transport = "in-process (simulated)"
    _states: dict[str, NodeState] = {}

    def __init__(self, node_id: str):
        self.node_id = node_id
        self.state = self._states.setdefault(node_id, NodeState(node_id))
        self.bytes_sent = 0

    def open(self, rid, participants, dims, q):
        self.state.open_round(rid, participants, dims, q)

    def submit(self, rid, participant, nonce, vector):
        payload = json.dumps({"participant": participant, "nonce": nonce, "vector": vector})
        self.bytes_sent += len(payload)
        self.state.submit(rid, participant, nonce, vector, len(payload))

    def local_sum(self, rid):
        return self.state.local_sum(rid)

    def close(self, rid):
        self.state.close(rid)


class HttpNodeClient:
    transport = "http (separate containers on one host = simulated trust domains)"

    def __init__(self, node_id: str, url: str):
        self.node_id, self.url = node_id, url.rstrip("/")
        self.coord = {"Authorization": f"Bearer {os.environ.get('CS_NODE_COORDINATOR_TOKEN', '')}"}
        self.client = {"Authorization": f"Bearer {os.environ.get('CS_NODE_CLIENT_TOKEN', '')}"}
        self.bytes_sent = 0

    def _req(self, method, path, headers, body=None):
        r = httpx.request(method, self.url + path, headers=headers, json=body, timeout=10)
        if r.status_code >= 400:
            raise NodeError(r.status_code, r.text[:200])
        return r.json()

    def open(self, rid, participants, dims, q):
        self._req("POST", f"/rounds/{rid}/open", self.coord, {"participants": participants, "dims": dims, "q": q})

    def submit(self, rid, participant, nonce, vector):
        body = {"participant": participant, "nonce": nonce, "vector": vector}
        self.bytes_sent += len(json.dumps(body))
        self._req("POST", f"/rounds/{rid}/shares", self.client, body)

    def local_sum(self, rid):
        return self._req("GET", f"/rounds/{rid}/sum", self.coord)["sum"]

    def close(self, rid):
        self._req("DELETE", f"/rounds/{rid}", self.coord)


def default_nodes() -> list:
    urls = get_settings().federation_node_urls
    if urls:
        pairs = [p.split("=", 1) for p in urls.split(";") if "=" in p]
        return [HttpNodeClient(n, u) for n, u in pairs]
    return [LocalNodeClient(n) for n in ("node-a", "node-b", "node-c")]


# ------------------------------------------------------------------ round
@dataclass
class RoundResult:
    round: FederationRound
    timings_ms: dict
    bytes_sent: int


def client_submit(db: Session, tenant_id, rid: str, nodes: list, start, end) -> int:
    """What ONE company runs locally: compute counts, validate range, split into shares, send share j to node j."""
    vec = local_vector(db, tenant_id, start, end)
    share_vecs = share_vector(vec, len(nodes), BOUND)
    nonce = secrets.token_hex(16)
    for node, sv in zip(nodes, share_vecs, strict=True):
        node.submit(rid, str(tenant_id), nonce, sv)
    db.add(FederationSubmission(tenant_id=tenant_id, round_id=rid, nonce=nonce, status="submitted"))
    return len(vec)


def run_round(
    db: Session,
    *,
    label: str,
    start: datetime,
    end: datetime,
    k_min: int = 3,
    alert_total: int = 3,
    alert_affected: int = 2,
    nodes: list | None = None,
    feedback: bool = True,
    tenant_ids: list | None = None,
    fail_tenant=None,
) -> RoundResult:
    nodes = nodes if nodes is not None else default_nodes()
    if tenant_ids is None:
        tenant_ids = list(db.scalars(select(Tenant.id).where(Tenant.federation_opt_in.is_(True))).all())
    participants = [str(t) for t in tenant_ids]
    dims = 2 * len(CATEGORIES)
    rnd = FederationRound(
        label=label,
        categories=CATEGORIES + [f"affected:{c}" for c in CATEGORIES],
        window_start=start,
        window_end=end,
        participants=participants,
        k_min=k_min,
        modulus=str(Q),
        bound=BOUND,
        nodes=[n.node_id for n in nodes],
        status="open",
        data_origin="synthetic",
    )
    db.add(rnd)
    db.flush()
    rid = str(rnd.id)
    timings: dict[str, float] = {}
    try:
        check_params(len(participants), BOUND, len(nodes))
    except ParameterError as e:
        rnd.status, rnd.error = "aborted", str(e)
        return RoundResult(rnd, timings, 0)
    t0 = time.perf_counter()
    for n in nodes:
        n.open(rid, participants, dims, Q)
    t1 = time.perf_counter()
    for tid in tenant_ids:
        if fail_tenant is not None and tid == fail_tenant:
            continue  # simulated dropout (test / experiment hook)
        client_submit(db, tid, rid, nodes, start, end)
    t2 = time.perf_counter()
    try:
        sums = [n.local_sum(rid) for n in nodes]
    except NodeError as e:
        rnd.status, rnd.error = "aborted", f"聚合中止（n-of-n，任一份額缺失即不輸出）：{e}"
        for n in nodes:
            n.close(rid)
        rnd.closed_at = now()
        return RoundResult(rnd, timings, sum(n.bytes_sent for n in nodes))
    totals = reconstruct_vector(sums)
    t3 = time.perf_counter()
    timings = {
        "open": (t1 - t0) * 1000,
        "share_and_submit": (t2 - t1) * 1000,
        "aggregate_reconstruct": (t3 - t2) * 1000,
    }
    for n in nodes:
        n.close(rid)
    rnd.closed_at = now()
    C = len(CATEGORIES)
    if len(participants) < k_min:
        rnd.status = "withheld"
        rnd.error = f"參與者 {len(participants)} < k_min {k_min}，依政策不發布總計"
        return RoundResult(rnd, timings, sum(n.bytes_sent for n in nodes))
    rnd.totals = {CATEGORIES[i]: {"total": totals[i], "affected_companies": totals[C + i]} for i in range(C)}
    rnd.alerts = [
        {
            "category": c,
            "total": v["total"],
            "affected_companies": v["affected_companies"],
            "rule": f"total>={alert_total} 且 affected>={alert_affected}",
        }
        for c, v in rnd.totals.items()
        if v["total"] >= alert_total and v["affected_companies"] >= alert_affected
    ]
    rnd.status = "published"
    if feedback and rnd.alerts:
        _apply_feedback(db, tenant_ids, {a["category"] for a in rnd.alerts}, start, end)
    return RoundResult(rnd, timings, sum(n.bytes_sent for n in nodes))


def _apply_feedback(db: Session, tenant_ids, categories: set[str], start, end) -> None:
    """ADR-013: flag related open findings; recompute rank. Confidence is NEVER changed."""
    for tid in tenant_ids:
        bind_tenant(db, tid)
        for f in db.scalars(
            select(Finding).where(
                Finding.tenant_id == tid,
                Finding.created_at >= start,
                Finding.created_at < end,
                Finding.status.in_(("open", "needs_confirmation")),
            )
        ).all():
            if categorize(f) in categories:
                f.federation_flag = True
                apply_rank(f, db.get(Asset, f.asset_id) if f.asset_id else None, is_known_exploited(f))
