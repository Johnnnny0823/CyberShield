"""Refresh the Taiwan incident timeline snapshot (ADR-031).

One HTTP GET of a single public page (the data is embedded in it as <script id="data">); no crawling, no link
following. The operator agreed to the use (author-reported, 2026-11-29) and updates the page about weekly, so a
minimum interval between fetches is enforced. The new data is validated with the same rules as the importer
BEFORE the snapshot file is replaced, and a diff summary is returned so changes are reviewed before committing.
"""

import datetime as dt
import hashlib
import json
import re
import tempfile
from pathlib import Path

import httpx

from app import incidents

PAGE_URL = "https://ipas-quiz.hiiii-lin.workers.dev/incidents"
MIN_INTERVAL_DAYS = 6
MAX_BYTES = 8 * 1024 * 1024
USER_AGENT = "CyberShield-research-prototype/0.1 (non-commercial; weekly snapshot)"
_DATA_RE = re.compile(r'<script type="application/json" id="data">(.*?)</script>', re.S)


class RefreshRefused(Exception):
    pass


def extract(html: str) -> tuple[dict, str]:
    m = _DATA_RE.search(html)
    if not m:
        raise ValueError("embedded data block not found: the page layout changed; refusing to guess")
    raw = m.group(1)
    data = json.loads(raw)
    if not isinstance(data.get("events"), list) or not data["events"]:
        raise ValueError("embedded data has no events")
    return data, hashlib.sha256(raw.encode()).hexdigest()


def _ids(events: list[dict]) -> dict[str, dict]:
    return {incidents.incident_id(e): e for e in events}


def diff(old: list[dict], new: list[dict]) -> dict:
    o, n = _ids(old), _ids(new)
    changed = [k for k in o.keys() & n.keys() if o[k] != n[k]]
    return {
        "before": len(o),
        "after": len(n),
        "added": len(n.keys() - o.keys()),
        "removed": len(o.keys() - n.keys()),
        "changed": len(changed),
        "newest_added": sorted((n[k]["date"] for k in n.keys() - o.keys()), reverse=True)[:5],
    }


def refresh(path: Path | None = None, force: bool = False, dry_run: bool = False, html: str | None = None) -> dict:
    path = path or incidents.KB_DIR / incidents.INCIDENT_FILE
    old = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"_meta": {}, "events": []}
    today = dt.date.today()
    last = old["_meta"].get("retrieved_at")
    if last and not force and html is None:
        age = (today - dt.date.fromisoformat(last)).days
        if age < MIN_INTERVAL_DAYS:
            raise RefreshRefused(f"last fetch was {age} day(s) ago (< {MIN_INTERVAL_DAYS}); use --force to override")
    if html is None:
        r = httpx.get(PAGE_URL, headers={"User-Agent": USER_AGENT}, timeout=30, follow_redirects=False)
        r.raise_for_status()
        if len(r.content) > MAX_BYTES:
            raise ValueError("page larger than expected; refusing")
        html = r.text
    data, digest = extract(html)
    incidents.validate_events(data["events"])  # same closed vocabularies and http(s)-only links as the importer
    summary = diff(old.get("events", []), data["events"])
    summary.update({"site_updated": data.get("updated"), "sha256_page_data": digest, "written": False})
    if digest == old["_meta"].get("sha256_page_data") or dry_run:
        return summary
    meta = {
        **old.get("_meta", {}),
        "source": PAGE_URL,
        "site_updated": data.get("updated"),
        "retrieved_at": today.isoformat(),
        "method": "single page GET; data embedded in the page (#data); no crawling (app.kb_refresh)",
        "sha256_page_data": digest,
    }
    out = {
        "_meta": meta,
        "events": data["events"],
        "acs_reports": data.get("acs", []),
        "rules": data.get("rules", []),
        "key_events": data.get("key", []),
    }
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False, suffix=".tmp") as tmp:
        json.dump(out, tmp, ensure_ascii=False, indent=1)
    Path(tmp.name).replace(path)  # atomic: a failed run never leaves a half-written snapshot
    summary["written"] = True
    return summary
