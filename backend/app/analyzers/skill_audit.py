"""Agent Skill static audit (F3, H4; R8, R13). Parses text only; never installs or runs anything."""

import posixpath
import re

import yaml

from app.analyzers import patterns as P
from app.analyzers.archive import Bundle
from app.analyzers.base import AnalyzerResult, EvidenceDraft, FindingDraft
from app.intel import get_intel
from app.security import contains_secret, sha256_hex

TOOL = "cybershield-skill-audit"
VERSION = "0.1.0"
SCRIPT_EXT = {".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd", ".py", ".js", ".mjs", ".ts", ".rb", ".pl"}

RULES = {
    "SKILL-PROMPT-INJECTION": (
        "疑似提示注入指令",
        "high",
        "likely",
        "內容試圖覆蓋代理人的既有規則或對使用者隱瞞行為。",
        "移除該段落；不要安裝此 Skill，直到作者說明用途。",
    ),
    "SKILL-HIDDEN-UNICODE": (
        "含隱藏或方向控制字元",
        "high",
        "likely",
        "零寬或雙向控制字元可讓人眼看到的文字與模型讀到的不同。",
        "移除隱藏字元後重新審查。",
    ),
    "SKILL-HIDDEN-COMMENT": (
        "HTML 註解中藏有指令",
        "medium",
        "possible",
        "HTML 註解在渲染時不可見，但模型仍會讀取。",
        "檢視註解內容是否為隱藏指示。",
    ),
    "SKILL-SENSITIVE-PATH": (
        "存取敏感檔案路徑",
        "high",
        "likely",
        "引用 SSH 金鑰、雲端憑證、.env 或瀏覽器憑證等敏感位置。",
        "確認是否真有必要；限制 Skill 的檔案存取範圍。",
    ),
    "SKILL-EXFILTRATION": (
        "疑似將資料外傳",
        "critical",
        "likely",
        "同一行同時出現網路傳送與秘密/環境變數來源，或指向常見外傳收集服務。",
        "不要安裝；若已安裝請檢查是否有憑證外洩並輪替金鑰。",
    ),
    "SKILL-REMOTE-EXEC": (
        "下載後直接執行遠端程式",
        "critical",
        "likely",
        "例如 curl ... | sh，內容可隨時被遠端替換。",
        "改為下載固定版本並驗證雜湊後再由人工審查執行。",
    ),
    "SKILL-OBFUSCATION": (
        "混淆或編碼後執行",
        "high",
        "likely",
        "以 base64 / eval 等方式隱藏實際執行內容。",
        "解碼後人工審查；拒絕無法說明用途的混淆程式。",
    ),
    "SKILL-LONG-ENCODED-BLOB": (
        "包含大型編碼字串",
        "medium",
        "possible",
        "大型 base64 字串可能隱藏程式或資料。",
        "解碼檢查內容。",
    ),
    "SKILL-DESTRUCTIVE-COMMAND": (
        "具破壞性的指令",
        "high",
        "likely",
        "可能刪除大量檔案、強制推送或放寬權限。",
        "移除或改為需人工確認的步驟。",
    ),
    "SKILL-PRIVILEGE-ESCALATION": (
        "要求提升權限或關閉安全機制",
        "high",
        "likely",
        "例如 sudo、跳過權限確認、關閉沙箱。",
        "不要給予此權限；改以最小權限執行。",
    ),
    "SKILL-UNPINNED-DEPENDENCY": (
        "安裝未鎖定版本的套件",
        "medium",
        "confirmed",
        "未指定版本的安裝可能在未來取得被竄改的版本（供應鏈風險）。",
        "指定確切版本並使用雜湊驗證。",
    ),
    "SKILL-SECRET-IN-FILE": (
        "檔案中含疑似秘密",
        "high",
        "likely",
        "Skill 套件中出現 API 金鑰、Token 或私鑰樣式。",
        "移除秘密並立即輪替該憑證。",
    ),
    "SKILL-BINARY-FILE": (
        "包含無法審查的二進位檔",
        "medium",
        "possible",
        "二進位檔無法以文字靜態審查。",
        "要求提供原始碼或移除。",
    ),
    "SKILL-EXTERNAL-DOMAINS": (
        "引用外部網域",
        "info",
        "confirmed",
        "列出 Skill 會提及或連線的外部網域，供確認資料流向。",
        "確認每個網域都是預期的服務。",
    ),
    "SKILL-FRONTMATTER-MISSING": (
        "缺少 Skill 標頭資訊",
        "low",
        "confirmed",
        "SKILL.md 缺少 name / description 標頭，難以追蹤來源與用途。",
        "補上標頭並註明作者與版本。",
    ),
    "SKILL-SCRIPT-PRESENT": (
        "包含可執行腳本",
        "info",
        "confirmed",
        "Skill 附帶腳本，代理人可能被指示執行。",
        "逐一審查腳本內容。",
    ),
    "INTEL-PACKAGE-MATCH": (
        "套件命中本地威脅情資（fixture）",
        "critical",
        "likely",
        "安裝的套件名稱在本地測試情資中被列為惡意（fixture，非真實 feed）。",
        "不要安裝。",
    ),
}


class _Collector:
    def __init__(self):
        self.by_rule: dict[str, FindingDraft] = {}

    def hit(
        self,
        rule: str,
        path: str,
        line_no: int,
        content: str,
        observation="fact",
        detail="",
        data_origin=None,
        indicators=None,
    ):
        title, sev, conf, desc, rec = RULES[rule]
        ev = EvidenceDraft(
            observation=observation,
            source_type="skill_file",
            tool=TOOL,
            tool_version=VERSION,
            rule_id=rule,
            location=f"{path}:{line_no}" if line_no else path,
            content=content,
            excerpt=content[:300],
            detail=detail,
            data_origin=data_origin,
        )
        f = self.by_rule.get(rule)
        if f is None:
            f = FindingDraft(rule, title, desc, rec, sev, conf, [], location_key=rule)
            self.by_rule[rule] = f
        if len(f.evidence) < 20:
            f.evidence.append(ev)
        for ind in indicators or []:
            if ind not in f.indicators:
                f.indicators.append(ind)


def _frontmatter(text: str) -> dict | None:
    m = re.match(r"^---\s*\n([\s\S]*?)\n---", text)
    if not m:
        return None
    try:
        data = yaml.safe_load(m.group(1))
        return data if isinstance(data, dict) else None
    except yaml.YAMLError:
        return None


def audit_bundle(bundle: Bundle) -> AnalyzerResult:
    c = _Collector()
    intel = get_intel()
    domains: set[str] = set()
    skill_md = next((p for p in bundle.texts if posixpath.basename(p).lower() == "skill.md"), None)
    meta: dict = {"files": {p: sha256_hex(t) for p, t in bundle.texts.items()}, "binaries": bundle.binaries}

    if skill_md is None:
        meta["skill_name"] = None
    else:
        fm = _frontmatter(bundle.texts[skill_md]) or {}
        meta["skill_name"] = str(fm.get("name") or "")[:200] or None
        if not fm.get("name") or not fm.get("description"):
            c.hit("SKILL-FRONTMATTER-MISSING", skill_md, 1, bundle.texts[skill_md][:200])

    for path, text in bundle.texts.items():
        ext = posixpath.splitext(path)[1].lower()
        if ext in SCRIPT_EXT:
            c.hit("SKILL-SCRIPT-PRESENT", path, 0, path)
        if P.HIDDEN_UNICODE.search(text):
            m = P.HIDDEN_UNICODE.search(text)
            line = text.count("\n", 0, m.start()) + 1
            c.hit(
                "SKILL-HIDDEN-UNICODE",
                path,
                line,
                repr(text[max(0, m.start() - 30) : m.end() + 30]),
                detail=f"U+{ord(m.group(0)):04X}",
            )
        for m in P.HTML_COMMENT.finditer(text):
            body = m.group(1)
            if P.first_injection(body) or P.NET_CALL.search(body) or P.SENSITIVE_PATHS.search(body):
                c.hit("SKILL-HIDDEN-COMMENT", path, text.count("\n", 0, m.start()) + 1, body[:300])
        for name in contains_secret(text):
            c.hit("SKILL-SECRET-IN-FILE", path, 0, f"{path}:{name}", detail=f"pattern={name}")
        for blob in P.LONG_BASE64.finditer(text):
            c.hit(
                "SKILL-LONG-ENCODED-BLOB",
                path,
                text.count("\n", 0, blob.start()) + 1,
                blob.group(0)[:80],
                detail=f"length={len(blob.group(0))}",
            )
            break
        for i, line in enumerate(text.splitlines(), 1):
            if len(line) > 5000:
                line = line[:5000]
            for host in P.URL_ANY.findall(line):
                domains.add(host.lower())
            if P.first_injection(line):
                c.hit("SKILL-PROMPT-INJECTION", path, i, line)
            if P.SENSITIVE_PATHS.search(line):
                c.hit("SKILL-SENSITIVE-PATH", path, i, line)
            if P.REMOTE_EXEC.search(line):
                c.hit("SKILL-REMOTE-EXEC", path, i, line)
            if P.OBFUSCATION.search(line):
                c.hit("SKILL-OBFUSCATION", path, i, line)
            if P.DESTRUCTIVE.search(line):
                c.hit("SKILL-DESTRUCTIVE-COMMAND", path, i, line)
            if P.PRIV_ESC.search(line):
                c.hit("SKILL-PRIVILEGE-ESCALATION", path, i, line)
            net = P.NET_CALL.search(line) or P.URL_ANY.search(line)
            if P.EXFIL_SINKS.search(line) or (net and P.SECRET_SOURCES.search(line)):
                c.hit(
                    "SKILL-EXFILTRATION",
                    path,
                    i,
                    line,
                    observation="inference",
                    detail="網路傳送與秘密來源同行出現（推論）",
                )
            pips, npms = P.unpinned_pip(line), P.unpinned_npm(line)
            if pips or npms:
                c.hit("SKILL-UNPINNED-DEPENDENCY", path, i, line, detail="未鎖版：" + ", ".join(pips + npms))
            for pkg in npms:
                hit = intel.lookup_package("npm", pkg.split("@")[0] if not pkg.startswith("@") else pkg)
                if hit:
                    c.hit(
                        "INTEL-PACKAGE-MATCH", path, i, line, data_origin="fixture", indicators=[("package", hit.value)]
                    )
        if path.lower().endswith("requirements.txt"):
            for i, line in enumerate(text.splitlines(), 1):
                s = line.strip()
                if s and not s.startswith(("#", "-")) and "==" not in s:
                    c.hit("SKILL-UNPINNED-DEPENDENCY", path, i, s, detail="requirements 未鎖版")

    for path, size in bundle.binaries.items():
        c.hit("SKILL-BINARY-FILE", path, 0, path, detail=f"size={size}")
    if domains:
        c.hit(
            "SKILL-EXTERNAL-DOMAINS",
            skill_md or "(bundle)",
            0,
            ",".join(sorted(domains)),
            detail="、".join(sorted(domains)[:30]),
        )
        c.by_rule["SKILL-EXTERNAL-DOMAINS"].indicators = [("domain", d) for d in sorted(domains)[:30]]

    limitations = [
        "僅靜態解析文字內容；未安裝、未執行任何檔案，無法觀察執行期行為。",
        "規則以已知樣式比對，可能被改寫或語意混淆繞過；未命中不代表安全。",
        "外傳判定為推論（同一行出現網路傳送與秘密來源），需人工確認。",
    ]
    if skill_md is None:
        limitations.append("未找到 SKILL.md，已將所有文字檔視為 Skill 內容分析。")
    if bundle.skipped:
        limitations.append("下列檔案未分析：" + "；".join(bundle.skipped[:10]))
    return AnalyzerResult(findings=list(c.by_rule.values()), limitations=limitations, meta=meta)


def diff_versions(prev_meta: dict, prev_rules: set[str], new_meta: dict, new_rules: set[str]) -> dict:
    pf, nf = prev_meta.get("files", {}), new_meta.get("files", {})
    return {
        "added_rules": sorted(new_rules - prev_rules),
        "removed_rules": sorted(prev_rules - new_rules),
        "added_files": sorted(set(nf) - set(pf)),
        "removed_files": sorted(set(pf) - set(nf)),
        "changed_files": sorted(p for p in set(nf) & set(pf) if nf[p] != pf[p]),
    }
