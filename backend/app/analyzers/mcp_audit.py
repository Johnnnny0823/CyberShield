"""MCP configuration & tool-description static audit (F4, H4; R12, R13).

Never connects to or starts an MCP server. Secret values are redacted at the very first step: the raw
config is not persisted; only the redacted structure and hashes are kept.
"""

import json
import re
from typing import Any
from urllib.parse import urlsplit

from app.analyzers import patterns as P
from app.analyzers.base import AnalyzerResult, EvidenceDraft, FindingDraft
from app.intel import get_intel
from app.security import REDACTED, contains_secret

TOOL = "cybershield-mcp-audit"
VERSION = "0.1.0"

SECRET_KEY = re.compile(r"(?i)(token|secret|password|passwd|api[_-]?key|apikey|auth|credential|private[_-]?key|cookie)")
PLACEHOLDER = re.compile(
    r"^\s*(\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|<[^>]+>|\{\{[^}]+\}\}|your[_-].*|xxx+|changeme|\*+|)\s*$", re.IGNORECASE
)
LAUNCHERS = {"npx", "npx.cmd", "uvx", "pipx", "bunx", "pnpm", "yarn", "dlx"}
SHELLS = {"bash", "sh", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe"}
BROAD_FS = re.compile(r"^(/|~|~/|\$HOME|%USERPROFILE%|[A-Za-z]:\\?|[A-Za-z]:/|/home|/Users|/root|C:\\Users\\?)$", re.I)
EXEC_WORDS = re.compile(
    r"(?i)\b(exec(ute)?|run|shell|command|eval|spawn|terminal|subprocess|powershell|bash)\b|執行|指令"
)
WRITE_WORDS = re.compile(
    r"(?i)\b(write|delete|remove|update|create|modify|send|post|transfer|pay|upload|move|drop|"
    r"insert|push|deploy|commit|email)\b|寫入|刪除|傳送|付款|轉帳|修改"
)

RULES = {
    "MCP-PLAINTEXT-SECRET": (
        "設定中含明文秘密",
        "high",
        "confirmed",
        "環境變數、標頭或參數中直接寫入 Token/金鑰。",
        "改用作業系統金鑰庫或環境變數參照，並輪替已暴露的秘密。",
    ),
    "MCP-UNPINNED-PACKAGE": (
        "以未鎖版本方式啟動 MCP 套件",
        "medium",
        "confirmed",
        "每次啟動可能下載不同版本，套件被接管時會直接執行惡意程式。",
        "指定確切版本（例如 pkg@1.2.3）。",
    ),
    "MCP-AUTO-INSTALL": (
        "自動安裝並執行套件（-y）",
        "low",
        "confirmed",
        "略過安裝確認。",
        "移除 -y 並先人工審查套件。",
    ),
    "MCP-REMOTE-NO-TLS": (
        "遠端 MCP 未使用 HTTPS",
        "high",
        "confirmed",
        "工具呼叫與回應可被竊聽或竄改。",
        "改用 HTTPS。",
    ),
    "MCP-REMOTE-SERVER": (
        "連線至遠端 MCP 服務",
        "info",
        "confirmed",
        "資料會送往第三方服務。",
        "確認服務提供者與資料處理條款。",
    ),
    "MCP-BROAD-FILESYSTEM": (
        "檔案系統存取範圍過寬",
        "high",
        "confirmed",
        "授權整個磁碟或使用者家目錄。",
        "只授權必要的專案資料夾。",
    ),
    "MCP-SHELL-LAUNCH": (
        "透過 shell 啟動伺服器",
        "high",
        "confirmed",
        "以 shell -c 啟動可串接任意指令。",
        "直接指定執行檔與固定參數。",
    ),
    "MCP-DOCKER-RISK": (
        "容器以高風險參數執行",
        "high",
        "confirmed",
        "使用 --privileged、掛載 Docker socket 或 host 網路，等同取得主機控制權。",
        "移除高風險參數。",
    ),
    "MCP-INTEL-PACKAGE": (
        "套件命中本地威脅情資（fixture）",
        "critical",
        "likely",
        "本地測試情資列為惡意（fixture）。",
        "移除此伺服器。",
    ),
    "MCP-TOOL-POISONING": (
        "工具描述含隱藏指令（工具投毒）",
        "critical",
        "likely",
        "工具描述會被模型讀取；其中的指令可能誘導模型讀取機密或對使用者隱瞞。",
        "停用此工具並回報提供者。",
    ),
    "MCP-TOOL-EXEC-CAPABILITY": (
        "工具可能具執行指令能力",
        "high",
        "possible",
        "依名稱與描述推論可執行指令或程式。",
        "設定為每次呼叫需人工確認。",
    ),
    "MCP-TOOL-WRITE-CAPABILITY": (
        "工具可能具寫入或對外動作能力",
        "medium",
        "possible",
        "依名稱與描述推論可修改資料或對外傳送。",
        "確認權限範圍，必要時要求人工確認。",
    ),
    "MCP-TOOL-DESTRUCTIVE-HINT": (
        "工具自行宣告具破壞性",
        "medium",
        "confirmed",
        "annotations.destructiveHint 為 true。",
        "要求人工確認後才可呼叫。",
    ),
    "MCP-CONFIG-INVALID": ("設定格式無法解析", "low", "confirmed", "無法解析為 JSON，未完成稽核。", "確認輸入格式。"),
}


class _C:
    def __init__(self):
        self.f: dict[str, FindingDraft] = {}

    def hit(
        self,
        rule,
        location,
        content,
        observation="fact",
        detail="",
        source_type="mcp_config",
        data_origin=None,
        indicators=None,
    ):
        title, sev, conf, desc, rec = RULES[rule]
        key = f"{rule}|{location.split('.')[0]}"
        fd = self.f.get(key)
        if fd is None:
            fd = FindingDraft(rule, f"{title}：{location.split('.')[0]}", desc, rec, sev, conf, [], location_key=key)
            self.f[key] = fd
        fd.evidence.append(
            EvidenceDraft(
                observation, source_type, TOOL, VERSION, rule, location, content, content[:300], detail, data_origin
            )
        )
        for i in indicators or []:
            if i not in fd.indicators:
                fd.indicators.append(i)


def redact_config(obj: Any, key: str = "") -> Any:
    """Recursively replace values of secret-looking keys and secret-looking strings."""
    if isinstance(obj, dict):
        return {
            k: (
                REDACTED
                if SECRET_KEY.search(k) and isinstance(v, str) and not PLACEHOLDER.match(v)
                else redact_config(v, k)
            )
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [redact_config(v, key) for v in obj]
    if isinstance(obj, str):
        return REDACTED if contains_secret(obj) else obj
    return obj


def _servers(cfg: dict) -> dict:
    for k in ("mcpServers", "servers", "mcp_servers"):
        if isinstance(cfg.get(k), dict):
            return cfg[k]
    if isinstance(cfg.get("mcp"), dict) and isinstance(cfg["mcp"].get("servers"), dict):
        return cfg["mcp"]["servers"]
    return {}


def _audit_server(c: _C, name: str, spec: dict) -> None:
    intel = get_intel()
    command = str(spec.get("command") or "")
    args = [str(a) for a in spec.get("args") or [] if isinstance(a, str | int | float)]
    base = command.replace("\\", "/").rsplit("/", 1)[-1].lower()
    env = spec.get("env") if isinstance(spec.get("env"), dict) else {}
    headers = spec.get("headers") if isinstance(spec.get("headers"), dict) else {}

    for where, mapping in (("env", env), ("headers", headers)):
        for k, v in mapping.items():
            if not isinstance(v, str) or PLACEHOLDER.match(v):
                continue
            if SECRET_KEY.search(k) or contains_secret(v):
                c.hit(
                    "MCP-PLAINTEXT-SECRET",
                    f"{name}.{where}.{k}",
                    f"{k}={REDACTED}",
                    detail="值已遮蔽；偵測依據：" + (", ".join(contains_secret(v)) or "鍵名"),
                )
    for i, a in enumerate(args):
        if contains_secret(a):
            c.hit("MCP-PLAINTEXT-SECRET", f"{name}.args[{i}]", REDACTED, detail="參數中含秘密樣式")

    if base in LAUNCHERS or (base in {"pnpm", "yarn"} and "dlx" in args):
        if any(a in ("-y", "--yes") for a in args):
            c.hit("MCP-AUTO-INSTALL", f"{name}.args", " ".join(args))
        pkgs = [a for a in args if not a.startswith("-") and a not in ("dlx", "exec", "run")]
        if pkgs:
            pkg = pkgs[0]
            body = pkg[1:] if pkg.startswith("@") else pkg
            pinned = ("@" in body and not body.endswith(("@latest", "@next"))) or "==" in pkg
            if not pinned:
                c.hit(
                    "MCP-UNPINNED-PACKAGE",
                    f"{name}.args",
                    f"{command} {' '.join(args)}",
                    detail=f"package={pkg}",
                    indicators=[("package", pkg)],
                )
            pname = (
                pkg if pkg.startswith("@") and pkg.count("@") == 1 else pkg.rsplit("@", 1)[0] if "@" in body else pkg
            )
            hit = intel.lookup_package("npm", pname)
            if hit:
                c.hit(
                    "MCP-INTEL-PACKAGE", f"{name}.args", pkg, data_origin="fixture", indicators=[("package", hit.value)]
                )
    if base in SHELLS and any(a in ("-c", "/c", "-Command", "-command", "/C") for a in args):
        c.hit("MCP-SHELL-LAUNCH", f"{name}.command", f"{command} {' '.join(args)}"[:300])
    if base in ("docker", "docker.exe", "podman"):
        joined = " ".join(args)
        if re.search(r"--privileged|docker\.sock|--network[= ]host|--pid[= ]host|--cap-add[= ](ALL|SYS_ADMIN)", joined):
            c.hit("MCP-DOCKER-RISK", f"{name}.args", joined[:300])
    looks_fs = "filesystem" in (name + " " + " ".join(args)).lower() or "fs" == name.lower()
    for i, a in enumerate(args):
        if (looks_fs or i == len(args) - 1) and BROAD_FS.match(a.strip()):
            c.hit("MCP-BROAD-FILESYSTEM", f"{name}.args[{i}]", a)
    url = spec.get("url") or spec.get("serverUrl")
    if isinstance(url, str) and url:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        local = host in ("localhost", "127.0.0.1", "::1")
        if parts.scheme == "http" and not local:
            c.hit("MCP-REMOTE-NO-TLS", f"{name}.url", url)
        if not local:
            c.hit("MCP-REMOTE-SERVER", f"{name}.url", f"{parts.scheme}://{host}", indicators=[("domain", host)])


def _audit_tool(c: _C, tool: dict, idx: int) -> None:
    name = str(tool.get("name") or f"tool[{idx}]")[:200]
    desc = str(tool.get("description") or "")
    schema = json.dumps(tool.get("inputSchema") or tool.get("input_schema") or {}, ensure_ascii=False)
    text = f"{desc}\n{schema}"
    loc = f"tool:{name}"
    if (
        P.first_injection(text)
        or P.HIDDEN_UNICODE.search(text)
        or P.SENSITIVE_PATHS.search(text)
        or P.EXFIL_SINKS.search(text)
    ):
        m = (
            P.first_injection(text)
            or P.HIDDEN_UNICODE.search(text)
            or P.SENSITIVE_PATHS.search(text)
            or P.EXFIL_SINKS.search(text)
        )
        c.hit("MCP-TOOL-POISONING", loc, text[max(0, m.start() - 80) : m.end() + 80], source_type="mcp_tool")
    ann = tool.get("annotations") if isinstance(tool.get("annotations"), dict) else {}
    if ann.get("destructiveHint") is True:
        c.hit("MCP-TOOL-DESTRUCTIVE-HINT", loc, "destructiveHint=true", source_type="mcp_tool")
    if EXEC_WORDS.search(name) or EXEC_WORDS.search(desc[:500]):
        c.hit(
            "MCP-TOOL-EXEC-CAPABILITY",
            loc,
            f"{name}: {desc[:200]}",
            observation="inference",
            source_type="mcp_tool",
            detail="依名稱/描述推論，未實際呼叫工具",
        )
    elif ann.get("readOnlyHint") is not True and (WRITE_WORDS.search(name) or WRITE_WORDS.search(desc[:500])):
        c.hit(
            "MCP-TOOL-WRITE-CAPABILITY",
            loc,
            f"{name}: {desc[:200]}",
            observation="inference",
            source_type="mcp_tool",
            detail="依名稱/描述推論，未實際呼叫工具",
        )


def audit(config_text: str, tools_text: str = "") -> tuple[AnalyzerResult, dict]:
    """Returns (result, redacted_config_for_storage)."""
    c = _C()
    redacted: dict = {}
    server_names: list[str] = []
    if config_text.strip():
        try:
            cfg = json.loads(config_text)
            if not isinstance(cfg, dict):
                raise ValueError
        except ValueError:
            c.hit("MCP-CONFIG-INVALID", "config", "(invalid json)")
            cfg = {}
        servers = _servers(cfg)
        server_names = list(servers)[:100]
        for name in server_names:
            if isinstance(servers[name], dict):
                _audit_server(c, str(name)[:100], servers[name])
        redacted = redact_config(cfg)
    tool_count = 0
    if tools_text.strip():
        try:
            tools = json.loads(tools_text)
            if isinstance(tools, dict):
                tools = tools.get("tools") or tools.get("result", {}).get("tools") or []
            if not isinstance(tools, list):
                raise ValueError
        except ValueError:
            c.hit("MCP-CONFIG-INVALID", "tools", "(invalid json)")
            tools = []
        for i, t in enumerate(tools[:500]):
            if isinstance(t, dict):
                _audit_tool(c, t, i)
                tool_count += 1
    limitations = [
        "僅分析宣告的設定與工具描述；未連線或啟動任何 MCP Server，看不到實際行為與回傳內容。",
        "「能力」類發現為依名稱與描述的推論，需人工確認。",
        "秘密值在分析前已遮蔽，系統不保存原始設定。",
    ]
    return AnalyzerResult(
        findings=list(c.f.values()), limitations=limitations, meta={"servers": server_names, "tool_count": tool_count}
    ), redacted
