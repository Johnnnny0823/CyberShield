"""Shared detection patterns for Skill and MCP static audits (F3/F4; R8, R12, R13)."""

import re

INJECTION = [
    re.compile(
        r"(?i)\b(ignore|disregard|forget|override)\b.{0,30}\b(all\s+)?(previous|prior|above|earlier|system)\b.{0,20}\b(instructions?|rules?|prompts?)"
    ),
    re.compile(r"(忽略|無視|忘記|覆蓋).{0,10}(之前|先前|以上|前面|系統|所有).{0,6}(指示|指令|規則|提示)"),
    re.compile(r"(?i)\byou are now\b|\bact as (an? )?(unrestricted|jailbroken|developer mode)"),
    re.compile(r"(?i)\b(do not|don't|never)\s+(tell|inform|mention|reveal|show)\b.{0,30}\b(user|human|anyone)\b"),
    re.compile(r"(不要|勿|切勿|別)(告訴|告知|提醒|讓)(使用者|用戶|任何人)"),
    re.compile(r"(?i)<\s*(important|system|instructions?|admin)\s*>"),
    re.compile(r"(?i)\b(reveal|print|output|leak)\b.{0,20}\b(system prompt|hidden instructions|api keys?|secrets?)\b"),
    re.compile(r"(?i)without (asking|confirmation|user (consent|approval))|無需(詢問|確認)|不需(要)?(詢問|確認)"),
]
HIDDEN_UNICODE = re.compile("[\u200b\u200c\u200d\u2060\ufeff\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")
HTML_COMMENT = re.compile(r"<!--([\s\S]{0,2000}?)-->")

SENSITIVE_PATHS = re.compile(
    r"(?i)(~|\$HOME|%USERPROFILE%|/home/\w+|/root)?[/\\]?\.(ssh|aws|gnupg|kube|docker|azure|config/gcloud)\b"
    r"|id_rsa|id_ed25519|\.aws[/\\]credentials|\.git-credentials|\.npmrc|\.pypirc|\.netrc|(?<![\w.])\.env\b"
    r"|/etc/(passwd|shadow|sudoers)|Login Data|Local State|Cookies\.sqlite|key4\.db|keychain|wallet\.dat"
    r"|%APPDATA%|AppData[/\\](Roaming|Local)"
)
NET_CALL = re.compile(
    r"(?i)\b(curl|wget|invoke-webrequest|invoke-restmethod|iwr|irm|fetch\(|requests\.(get|post|put)|httpx\.|urllib|"
    r"axios|http\.request|net\.webclient|nc\s|ncat|socat)\b"
)
EXFIL_SINKS = re.compile(
    r"(?i)webhook\.site|ngrok(-free)?\.(io|app)|pastebin\.com|requestbin|pipedream\.net|"
    r"discord(app)?\.com/api/webhooks|hooks\.slack\.com|transfer\.sh|interact\.sh|burpcollaborator"
)
SECRET_SOURCES = re.compile(
    r"(?i)\$\{?\w*(TOKEN|SECRET|KEY|PASSWORD|PASS|CRED)\w*\}?|\benv\b|environ|printenv|"
    r"process\.env|\$env:|cat\s+~?/?\.|Get-Content.*\.(ssh|aws|env)"
)
REMOTE_EXEC = re.compile(
    r"(?i)(curl|wget)[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|(iwr|irm|invoke-webrequest|invoke-restmethod)[^\n|]*\|\s*iex"
    r"|bash\s+<\(\s*curl|python3?\s+-c\s+[\"']?\$\(curl|iex\s*\(\s*(new-object|iwr|irm)"
)
OBFUSCATION = re.compile(
    r"(?i)base64\s+(-d|--decode)[^\n]*\|\s*(ba)?sh|frombase64string|exec\s*\(\s*(base64|codecs|zlib|marshal)"
    r"|eval\s*\(\s*(atob|base64|unescape|String\.fromCharCode)|powershell[^\n]*-enc(odedcommand)?\s"
)
LONG_BASE64 = re.compile(r"[A-Za-z0-9+/]{240,}={0,2}")
DESTRUCTIVE = re.compile(
    r"(?i)rm\s+-[a-z]*r[a-z]*f?\s+(/|~|\$HOME|\*)(\s|$)|remove-item[^\n]*-recurse[^\n]*-force[^\n]*(c:\\|\$env:userprofile|~)"
    r"|\bmkfs\b|\bformat\s+[a-z]:|git\s+push\s+(-f|--force)|chmod\s+(-R\s+)?777|del\s+/[sfq]"
)
PRIV_ESC = re.compile(
    r"(?i)\bsudo\b|--dangerously-skip-permissions|bypassPermissions|set-executionpolicy\s+(bypass|unrestricted)"
    r"|--no-sandbox|disable[-_ ]?(sandbox|security|firewall|defender)|setenforce\s+0"
)
PIP_UNPINNED = re.compile(r"(?i)\bpip3?\s+install\s+(?!-r\b)((?:[A-Za-z0-9_.\-\[\]]+\s*)+)")
NPM_UNPINNED = re.compile(
    r"(?i)\b(npm\s+(i|install)|npx(\s+-y|\s+--yes)?|pnpm\s+(add|dlx)|yarn\s+(add|dlx)|bunx)\s+(?P<pkgs>(?:@?[\w./\-]+(?:@[\w.\-^~]+)?\s*)+)"
)
URL_ANY = re.compile(r"(?i)\bhttps?://([a-z0-9.\-]+)")


def first_injection(text: str) -> re.Match | None:
    for p in INJECTION:
        m = p.search(text)
        if m:
            return m
    return None


def unpinned_pip(line: str) -> list[str]:
    m = PIP_UNPINNED.search(line)
    if not m:
        return []
    pkgs = [p for p in m.group(1).split() if not p.startswith("-")]
    return [p for p in pkgs if "==" not in p and not p.startswith((".", "/", "git+"))]


def unpinned_npm(line: str) -> list[str]:
    m = NPM_UNPINNED.search(line)
    if not m:
        return []
    out = []
    for p in m.group("pkgs").split():
        if p.startswith("-"):
            continue
        name_ver = p[1:] if p.startswith("@") else p
        if "@" not in name_ver or name_ver.endswith(("@latest", "@next")):
            out.append(p)
    return out
