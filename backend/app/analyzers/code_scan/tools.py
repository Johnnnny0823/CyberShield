"""External scanner adapters (ADR-008): Gitleaks, Semgrep CE, OSV-Scanner, Trivy.

Each adapter: detect() -> (available, version_or_reason); run(workdir) -> list[FindingDraft].
Tools run as child processes with an argument list (no shell), a scrubbed environment, a timeout and an
output size cap. The scanned code is never executed: these tools only read files.
"""

import json
import os
import shutil
import subprocess  # noqa: S404 - controlled use, argument lists only
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from app.analyzers.base import EvidenceDraft, FindingDraft
from app.config import get_settings
from app.security import redact

RULES_DIR = Path(__file__).with_name("semgrep_rules")


class ToolTimeout(Exception):
    pass


@dataclass
class ToolStatus:
    name: str
    available: bool
    version: str
    reason: str = ""
    state: str = "pending"  # pending|ok|unavailable|timeout|error
    result_count: int = 0

    def as_dict(self):
        return self.__dict__.copy()


def _env(tmp: str) -> dict:
    keep = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "LANG", "TZ") if k in os.environ}
    return {
        **keep,
        "HOME": tmp,
        "USERPROFILE": tmp,
        "XDG_CACHE_HOME": tmp,
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
        "NO_COLOR": "1",
        "PYTHONIOENCODING": "utf-8",
    }


def run_tool(cmd: list[str], cwd: str, timeout: int | None = None) -> tuple[int, bytes, bytes]:
    s = get_settings()
    timeout = timeout or s.scan_timeout_seconds
    with tempfile.TemporaryDirectory(prefix="cs-tool-home-") as home:
        kwargs = {"start_new_session": True} if sys.platform != "win32" else {}
        try:
            p = subprocess.run(  # noqa: S603 - fixed tool binary, argument list, no shell
                cmd,
                cwd=cwd,
                env=_env(home),
                capture_output=True,
                timeout=timeout,  # noqa: S603
                stdin=subprocess.DEVNULL,
                check=False,
                **kwargs,
            )
        except subprocess.TimeoutExpired as e:
            raise ToolTimeout(f"{cmd[0]} 超過 {timeout} 秒逾時") from e
    if len(p.stdout) > s.scan_output_max_bytes:
        raise ValueError("工具輸出超過大小上限")
    return p.returncode, p.stdout, p.stderr


def _version(binary: str, args: list[str]) -> str:
    try:
        rc, out, err = run_tool([binary, *args], cwd=tempfile.gettempdir(), timeout=90)
        text = (out or err).decode("utf-8", "replace").strip().splitlines()
        return text[0][:80] if text else "unknown"
    except Exception:  # noqa: BLE001
        return "unknown"


class Adapter:
    name = ""
    binary = ""
    version_args = ["--version"]

    def detect(self) -> ToolStatus:
        path = shutil.which(self.binary)
        if not path:
            return ToolStatus(self.name, False, "", reason=f"{self.binary} 未安裝", state="unavailable")
        return ToolStatus(self.name, True, _version(path, self.version_args))

    def run(self, workdir: str, status: ToolStatus) -> list[FindingDraft]:
        raise NotImplementedError


class Gitleaks(Adapter):
    name, binary, version_args = "gitleaks", "gitleaks", ["version"]

    def run(self, workdir, status):
        with tempfile.TemporaryDirectory() as out:
            report = os.path.join(out, "r.json")
            run_tool(
                [
                    self.binary,
                    "dir",
                    workdir,
                    "--report-format",
                    "json",
                    "--report-path",
                    report,
                    "--redact",
                    "--no-banner",
                    "--exit-code",
                    "0",
                ],
                cwd=workdir,
            )
            data = json.loads(Path(report).read_text(encoding="utf-8") or "[]")
        res = []
        for r in data:
            loc = f"{os.path.relpath(r.get('File', ''), workdir).replace(os.sep, '/')}:{r.get('StartLine', 0)}"
            rid = str(r.get("RuleID", "gitleaks"))[:80]
            res.append(
                FindingDraft(
                    f"GITLEAKS-{rid}",
                    f"[Gitleaks] {r.get('Description', rid)}",
                    "Gitleaks 偵測到疑似秘密（值已由工具遮蔽）。",
                    "移除秘密並輪替憑證；檢查 Git 歷史。",
                    "high",
                    "likely",
                    [
                        EvidenceDraft(
                            "fact",
                            "code",
                            "gitleaks",
                            status.version,
                            rid,
                            loc,
                            f"{loc}|{rid}",
                            redact(str(r.get("Match", ""))[:300]),
                        )
                    ],
                    location_key=loc,
                )
            )
        return res


class Semgrep(Adapter):
    name, binary = "semgrep", "semgrep"
    SEV = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}

    def run(self, workdir, status):
        rc, out, err = run_tool(
            [
                self.binary,
                "scan",
                "--config",
                str(RULES_DIR),
                "--json",
                "--metrics=off",
                "--disable-version-check",
                "--no-git-ignore",
                "--quiet",
                workdir,
            ],
            cwd=workdir,
        )
        data = json.loads(out.decode("utf-8") or "{}")
        res = []
        for r in data.get("results", []):
            extra = r.get("extra", {})
            meta = extra.get("metadata", {})
            rel = os.path.relpath(r.get("path", ""), workdir).replace(os.sep, "/")
            loc = f"{rel}:{r.get('start', {}).get('line', 0)}"
            rid = r.get("check_id", "semgrep").rsplit(".", 1)[-1][:80]
            res.append(
                FindingDraft(
                    rid,
                    f"[Semgrep] {extra.get('message', rid)[:200]}",
                    redact(extra.get("message", "")),
                    meta.get("fix_hint", "依規則說明修補並重新掃描。"),
                    self.SEV.get(extra.get("severity"), "medium"),
                    meta.get("confidence", "likely").lower()
                    if meta.get("confidence", "").lower() in ("likely", "possible")
                    else "likely",
                    [
                        EvidenceDraft(
                            "fact",
                            "code",
                            "semgrep",
                            status.version,
                            rid,
                            loc,
                            f"{loc}|{rid}",
                            redact(str(extra.get("lines", ""))[:300]),
                            detail=", ".join(meta.get("cwe", [])),
                        )
                    ],
                    category=meta.get("category", "security"),
                    location_key=loc,
                )
            )
        return res


class OsvScanner(Adapter):
    name, binary = "osv-scanner", "osv-scanner"

    def detect(self):
        st = super().detect()
        if st.available and not get_settings().offline_vuln_db_dir:
            return ToolStatus(
                self.name,
                False,
                st.version,
                reason="未配置離線漏洞資料庫（CS_OFFLINE_VULN_DB_DIR），依預設不連網下載",
                state="unavailable",
            )
        return st

    def run(self, workdir, status):
        db = get_settings().offline_vuln_db_dir
        rc, out, err = run_tool(
            [
                self.binary,
                "scan",
                "source",
                "-r",
                "--offline-vulnerabilities",
                "--local-db-path",
                db,
                "--format",
                "json",
                workdir,
            ],
            cwd=workdir,
        )
        data = json.loads(out.decode("utf-8") or "{}")
        res = []
        for result in data.get("results", []):
            src = os.path.relpath(result.get("source", {}).get("path", ""), workdir).replace(os.sep, "/")
            for pkg in result.get("packages", []):
                p = pkg.get("package", {})
                for v in pkg.get("vulnerabilities", []):
                    sev = str((v.get("database_specific") or {}).get("severity", "MODERATE")).upper()
                    sevmap = {
                        "CRITICAL": "critical",
                        "HIGH": "high",
                        "MODERATE": "medium",
                        "MEDIUM": "medium",
                        "LOW": "low",
                    }
                    res.append(
                        FindingDraft(
                            v.get("id", "OSV"),
                            f"[OSV] {p.get('name')} {p.get('version')}：{v.get('summary', v.get('id'))}"[:300],
                            str(v.get("summary", ""))[:2000],
                            "升級至已修補版本並重新掃描。",
                            sevmap.get(sev, "medium"),
                            "likely",
                            [
                                EvidenceDraft(
                                    "fact",
                                    "dependency",
                                    "osv-scanner",
                                    status.version,
                                    v.get("id", "OSV"),
                                    src,
                                    f"{src}|{p.get('name')}|{v.get('id')}",
                                    f"{p.get('name')}@{p.get('version')}",
                                    detail="aliases=" + ",".join(v.get("aliases", [])[:5]),
                                )
                            ],
                            indicators=[("package", f"{p.get('ecosystem')}:{p.get('name')}")],
                            location_key=f"{src}|{p.get('name')}|{v.get('id')}",
                        )
                    )
        return res


class Trivy(Adapter):
    name, binary = "trivy", "trivy"

    def detect(self):
        st = super().detect()
        if st.available and not get_settings().offline_vuln_db_dir:
            return ToolStatus(
                self.name, False, st.version, reason="未配置離線漏洞資料庫，依預設不連網下載", state="unavailable"
            )
        return st

    def run(self, workdir, status):
        db = get_settings().offline_vuln_db_dir
        rc, out, err = run_tool(
            [
                self.binary,
                "fs",
                "--offline-scan",
                "--skip-db-update",
                "--skip-java-db-update",
                "--cache-dir",
                db,
                "--scanners",
                "vuln",
                "--format",
                "json",
                "--quiet",
                workdir,
            ],
            cwd=workdir,
        )
        data = json.loads(out.decode("utf-8") or "{}")
        res = []
        for r in data.get("Results", []) or []:
            target = r.get("Target", "")
            for v in r.get("Vulnerabilities", []) or []:
                vid = v.get("VulnerabilityID", "TRIVY")
                res.append(
                    FindingDraft(
                        vid,
                        f"[Trivy] {v.get('PkgName')} {v.get('InstalledVersion')}：{v.get('Title', vid)}"[:300],
                        str(v.get("Description", ""))[:2000],
                        f"升級至 {v.get('FixedVersion') or '已修補版本'}。",
                        str(v.get("Severity", "MEDIUM")).lower()
                        if str(v.get("Severity", "")).lower() in ("critical", "high", "medium", "low")
                        else "medium",
                        "likely",
                        [
                            EvidenceDraft(
                                "fact",
                                "dependency",
                                "trivy",
                                status.version,
                                vid,
                                target,
                                f"{target}|{vid}",
                                f"{v.get('PkgName')}@{v.get('InstalledVersion')}",
                            )
                        ],
                        indicators=[("package", str(v.get("PkgName")))],
                        location_key=f"{target}|{vid}",
                    )
                )
        return res


ADAPTERS = {a.name: a for a in (Gitleaks(), Semgrep(), OsvScanner(), Trivy())}


def tool_inventory() -> list[dict]:
    return [a.detect().as_dict() for a in ADAPTERS.values()]
