"""Built-in deterministic code checks that need no external tool (always available).

- cybershield-secrets: secret patterns (values never stored; only pattern name + redacted excerpt).
- cybershield-deps: dependency manifests -> unpinned versions, fixture known-malicious packages.
These complement, not replace, Gitleaks/Semgrep/OSV-Scanner/Trivy.
"""

import json
import posixpath
import re

from app.analyzers.base import EvidenceDraft, FindingDraft
from app.intel import get_intel
from app.security import contains_secret

VERSION = "0.1.0"
SKIP_DIRS = ("node_modules/", ".git/", ".venv/", "venv/", "__pycache__/", "dist/", "build/", ".next/")
NPM_PINNED = re.compile(r"^\d+\.\d+\.\d+([\-+][\w.\-]+)?$")


def scan_secrets(files: dict[str, str]) -> list[FindingDraft]:
    out = []
    for path, text in files.items():
        if path.startswith(SKIP_DIRS) or "/node_modules/" in path:
            continue
        for i, line in enumerate(text.splitlines(), 1):
            names = contains_secret(line[:4000])
            if names:
                out.append(
                    FindingDraft(
                        "CS-SECRET-PATTERN",
                        f"疑似硬編碼秘密（{', '.join(names)}）",
                        "原始碼中出現金鑰、Token、密碼或私鑰樣式。秘密值已遮蔽，系統不保存原值。",
                        "移除秘密、改用秘密管理服務，並立即輪替該憑證（即使已刪除，Git 歷史仍可能保留）。",
                        "high",
                        "likely",
                        [
                            EvidenceDraft(
                                "fact",
                                "code",
                                "cybershield-secrets",
                                VERSION,
                                "CS-SECRET-PATTERN",
                                f"{path}:{i}",
                                f"{path}:{i}:{line}",
                                line[:300],
                                detail="patterns=" + ",".join(names),
                            )
                        ],
                        location_key=f"{path}:{i}",
                    )
                )
    return out


def _dep_finding(path, name, spec, ecosystem, reason) -> FindingDraft:
    return FindingDraft(
        "CS-DEP-UNPINNED",
        f"依賴未鎖定確切版本：{name}",
        f"{ecosystem} 套件 {name} 的版本規格為「{spec or '(未指定)'}」。{reason}",
        "鎖定確切版本並提交 lockfile；升級時審查變更內容。",
        "low",
        "confirmed",
        [
            EvidenceDraft(
                "fact",
                "dependency",
                "cybershield-deps",
                VERSION,
                "CS-DEP-UNPINNED",
                path,
                f"{path}|{name}|{spec}",
                f"{name} {spec}",
            )
        ],
        category="security",
        indicators=[("package", f"{ecosystem}:{name}")],
        location_key=f"{path}|{name}",
    )


def scan_dependencies(files: dict[str, str]) -> tuple[list[FindingDraft], list[str]]:
    intel = get_intel()
    out: list[FindingDraft] = []
    manifests = []
    for path, text in files.items():
        base = posixpath.basename(path)
        if "/node_modules/" in f"/{path}":
            continue
        pkgs: list[tuple[str, str, str]] = []
        if base == "package.json":
            manifests.append(path)
            try:
                doc = json.loads(text)
            except json.JSONDecodeError:
                continue
            for sect in ("dependencies", "devDependencies", "optionalDependencies"):
                for n, v in (doc.get(sect) or {}).items():
                    pkgs.append(("npm", n, str(v)))
            has_lock = any(
                posixpath.dirname(p) == posixpath.dirname(path)
                and posixpath.basename(p) in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock")
                for p in files
            )
            for eco, n, v in pkgs:
                if not NPM_PINNED.match(v) and not has_lock:
                    out.append(_dep_finding(path, n, v, eco, "且未找到 lockfile，安裝結果不可重現。"))
        elif base == "requirements.txt" or re.fullmatch(r"requirements[-\w]*\.txt", base):
            manifests.append(path)
            for line in text.splitlines():
                s = line.split("#")[0].strip()
                if not s or s.startswith("-"):
                    continue
                m = re.match(r"([A-Za-z0-9_.\-]+)(\[.*\])?\s*(.*)", s)
                if not m:
                    continue
                n, spec = m.group(1), m.group(3).strip()
                pkgs.append(("pypi", n, spec))
                if not spec.startswith("=="):
                    out.append(_dep_finding(path, n, spec, "pypi", "未使用 == 鎖定版本。"))
        for eco, n, _v in pkgs:
            hit = intel.lookup_package(eco, n)
            if hit:
                out.append(
                    FindingDraft(
                        "INTEL-PACKAGE-MATCH",
                        f"依賴命中本地威脅情資（fixture）：{n}",
                        f"套件 {n} 在本地測試情資中被列為 {hit.category}（fixture，非真實 feed）。",
                        "移除該依賴並檢查是否已被安裝執行。",
                        "critical",
                        "likely",
                        [
                            EvidenceDraft(
                                "fact",
                                "intel",
                                "fixture-intel",
                                get_intel().version,
                                "INTEL-PACKAGE-MATCH",
                                path,
                                f"{path}|{n}",
                                n,
                                data_origin="fixture",
                            )
                        ],
                        indicators=[("package", f"{eco}:{n}")],
                        location_key=f"{path}|{n}|intel",
                    )
                )
    return out, manifests
