"""Threat-intel adapters (ADR-009). Only the local fixture adapter exists; real feeds need authorization."""

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from app.config import REPO_ROOT

FIXTURE_DIR = REPO_ROOT / "fixtures" / "intel"


@dataclass(frozen=True)
class IntelHit:
    indicator_type: str
    value: str
    category: str
    source: str
    data_origin: str


class IntelAdapter:
    name = "abstract"
    version = "0"
    data_origin = "authorized_real"

    def lookup_domain(self, registered_domain: str) -> IntelHit | None:
        raise NotImplementedError

    def lookup_package(self, ecosystem: str, name: str) -> IntelHit | None:
        raise NotImplementedError


class FixtureIntelAdapter(IntelAdapter):
    name = "fixture-intel"
    data_origin = "fixture"

    def __init__(self, path: Path = FIXTURE_DIR / "blocklist.json"):
        data = json.loads(path.read_text(encoding="utf-8"))
        self.version = data["_meta"]["version"]
        self._domains = {d["value"].lower(): d for d in data["domains"]}
        self._packages = {(p["ecosystem"], p["name"].lower()): p for p in data["packages"]}
        self.known_exploited = set(data.get("known_exploited_rules", []))
        self.shorteners = set(data.get("shorteners", []))
        self.heuristic_tlds = set(data.get("heuristic_tlds", []))

    def lookup_domain(self, registered_domain: str) -> IntelHit | None:
        d = self._domains.get(registered_domain.lower())
        return IntelHit("domain", registered_domain, d["category"], d["source"], "fixture") if d else None

    def lookup_package(self, ecosystem: str, name: str) -> IntelHit | None:
        p = self._packages.get((ecosystem, name.lower()))
        return IntelHit("package", f"{ecosystem}:{name}", p["category"], p["source"], "fixture") if p else None


@lru_cache
def get_intel() -> FixtureIntelAdapter:
    return FixtureIntelAdapter()


@lru_cache
def get_brands() -> list[dict]:
    return json.loads((FIXTURE_DIR / "brands.json").read_text(encoding="utf-8"))["brands"]
