"""Orchestrates a code scan over an in-memory bundle or an authorized workspace (S5)."""

import os
import tempfile
from pathlib import Path

from app.analyzers.base import AnalyzerResult
from app.analyzers.code_scan.builtin import SKIP_DIRS, scan_dependencies, scan_secrets
from app.analyzers.code_scan.tools import ADAPTERS, ToolTimeout
from app.config import get_settings

TEXT_LIMIT_FILES = 5000


def load_workspace(root: str) -> dict[str, str]:
    """Read text files under an authorized root. Symlinks are never followed (T9)."""
    s = get_settings()
    base = Path(root).resolve()
    files: dict[str, str] = {}
    total = 0
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        rel_dir = os.path.relpath(dirpath, base).replace(os.sep, "/")
        dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d)) and f"{d}/" not in SKIP_DIRS]
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            if os.path.islink(p):
                continue
            size = os.path.getsize(p)
            if size > s.max_text_bytes:
                continue
            total += size
            if total > s.max_extracted_bytes or len(files) >= TEXT_LIMIT_FILES:
                return files
            try:
                with open(p, "rb") as fh:
                    files[(fn if rel_dir == "." else f"{rel_dir}/{fn}")] = fh.read().decode("utf-8")
            except (UnicodeDecodeError, OSError):
                continue
    return files


def materialize(files: dict[str, str], dest: str) -> None:
    root = Path(dest).resolve()
    for rel, text in files.items():
        target = (root / rel).resolve()
        if root not in target.parents:
            continue  # defense in depth; names were validated on upload
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")


def scan(files: dict[str, str], tools: list[str]) -> AnalyzerResult:
    findings = []
    statuses: dict[str, dict] = {}
    secrets = scan_secrets(files)
    deps, manifests = scan_dependencies(files)
    findings += secrets + deps
    statuses["cybershield-secrets"] = {
        "name": "cybershield-secrets",
        "available": True,
        "version": "0.1.0",
        "state": "ok",
        "result_count": len(secrets),
        "reason": "",
    }
    statuses["cybershield-deps"] = {
        "name": "cybershield-deps",
        "available": True,
        "version": "0.1.0",
        "state": "ok",
        "result_count": len(deps),
        "reason": "",
    }
    with tempfile.TemporaryDirectory(prefix="cs-scan-") as work:
        materialize(files, work)
        for name in tools:
            adapter = ADAPTERS.get(name)
            if adapter is None:
                continue
            st = adapter.detect()
            if not st.available:
                statuses[name] = st.as_dict()
                continue
            try:
                got = adapter.run(work, st)
                st.state, st.result_count = "ok", len(got)
                findings += got
            except ToolTimeout as e:
                st.state, st.reason = "timeout", str(e)
            except Exception as e:  # noqa: BLE001 - tool failure must not fail the whole scan
                st.state, st.reason = "error", f"{type(e).__name__}: {str(e)[:200]}"
            statuses[name] = st.as_dict()
    limitations = [
        "只進行靜態掃描：不安裝依賴、不建置、不執行受檢程式碼。",
        "程式碼品質（category=quality）與資安問題分開呈現。",
    ]
    for name, st in statuses.items():
        if st["state"] == "unavailable":
            limitations.append(f"{name} 不可用：{st['reason']}（結果不含此工具的偵測範圍）")
        elif st["state"] in ("timeout", "error"):
            limitations.append(f"{name} 執行失敗（{st['state']}）：{st['reason']}")
    return AnalyzerResult(
        findings=findings,
        limitations=limitations,
        meta={"file_count": len(files), "manifests": manifests},
        tool_status=statuses,
    )
