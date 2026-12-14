"""Plain-language knowledge about commonly exposed services (ADR-045).

Severity here is the CyberShield default for "this service answered on this port in the imported report";
it is a heuristic for ordering, not a vulnerability verdict. Port numbers are conventions: a service may run
elsewhere, so nmap's detected service name wins over the port number when present.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class ServiceInfo:
    key: str
    label: str
    severity: str
    why: str
    fix: str


_REMOTE = (
    "不要直接對外開放。改為先連 VPN 再使用，並啟用多因素驗證或來源 IP 白名單；不再需要就關閉路由器／防火牆的轉送。"
)
_DB = "資料庫不應直接對外。關閉轉送，只允許內部應用程式連線；確認帳號密碼不是預設值。"

SERVICES: dict[str, ServiceInfo] = {
    "rdp": ServiceInfo("rdp", "遠端桌面（RDP）", "high", "勒索軟體最常見的入口之一，常遭暴力破解或漏洞利用。", _REMOTE),
    "smb": ServiceInfo(
        "smb",
        "Windows 檔案分享（SMB）",
        "critical",
        "不應出現在網際網路上；歷史上多次大規模蠕蟲攻擊利用此服務。",
        "立即在路由器／防火牆關閉此轉送；檔案分享改經 VPN。",
    ),
    "telnet": ServiceInfo(
        "telnet",
        "Telnet 遠端管理",
        "high",
        "明文傳輸帳號密碼，常見於預設密碼未改的設備。",
        "停用 Telnet，改用 SSH 並限制來源；更改預設密碼。",
    ),
    "vnc": ServiceInfo("vnc", "VNC 遠端控制", "high", "可直接控制畫面，常見弱密碼或未設密碼。", _REMOTE),
    "ftp": ServiceInfo(
        "ftp", "FTP 檔案傳輸", "medium", "明文傳輸帳號密碼與檔案。", "改用 SFTP／HTTPS 並限制來源；不需要就關閉。"
    ),
    "ssh": ServiceInfo(
        "ssh",
        "SSH 遠端管理",
        "low",
        "本身加密，但對外時會持續遭暴力破解嘗試。",
        "停用密碼登入改用金鑰，限制來源 IP，保持更新。",
    ),
    "mssql": ServiceInfo("mssql", "SQL Server 資料庫", "high", "資料庫直接對外，可被暴力破解或利用漏洞。", _DB),
    "mysql": ServiceInfo("mysql", "MySQL 資料庫", "high", "資料庫直接對外，可被暴力破解或利用漏洞。", _DB),
    "postgresql": ServiceInfo("postgresql", "PostgreSQL 資料庫", "high", "資料庫直接對外。", _DB),
    "mongodb": ServiceInfo("mongodb", "MongoDB 資料庫", "high", "曾有大量未設密碼的實例遭勒索清空。", _DB),
    "redis": ServiceInfo("redis", "Redis", "high", "預設無驗證時可被直接寫入資料或執行指令。", _DB),
    "elasticsearch": ServiceInfo("elasticsearch", "Elasticsearch", "high", "預設無驗證時資料可被直接讀取。", _DB),
    "nas": ServiceInfo(
        "nas",
        "NAS 管理介面",
        "high",
        "管理介面若有漏洞，攻擊者可直接加密整台 NAS，包括放在上面的備份。",
        "關閉從網際網路存取管理介面，改用 VPN；更新韌體與套件、移除不用的套件；備份至少一份離線。",
    ),
    "http": ServiceInfo(
        "http",
        "網頁服務（HTTP）",
        "low",
        "需確認是哪個系統（官網、ERP、設備管理頁）。業務系統與設備管理頁不應直接對外。",
        "確認用途；業務系統改為 VPN 後使用或限制來源，並向廠商確認版本與修補狀態；明文 HTTP 改用 HTTPS。",
    ),
    "https": ServiceInfo(
        "https",
        "網頁服務（HTTPS）",
        "info",
        "需確認是哪個系統（官網、ERP、設備管理頁）。業務系統與設備管理頁不應直接對外。",
        "確認用途；業務系統改為 VPN 後使用或限制來源，並向廠商確認版本與修補狀態。",
    ),
}

PORTS = {
    3389: "rdp",
    445: "smb",
    139: "smb",
    23: "telnet",
    5900: "vnc",
    21: "ftp",
    22: "ssh",
    1433: "mssql",
    3306: "mysql",
    5432: "postgresql",
    27017: "mongodb",
    6379: "redis",
    9200: "elasticsearch",
    5000: "nas",
    5001: "nas",
    8080: "http",
    80: "http",
    443: "https",
    8443: "https",
}

NMAP_NAMES = {
    "ms-wbt-server": "rdp",
    "microsoft-ds": "smb",
    "netbios-ssn": "smb",
    "telnet": "telnet",
    "vnc": "vnc",
    "ftp": "ftp",
    "ssh": "ssh",
    "ms-sql-s": "mssql",
    "mysql": "mysql",
    "postgresql": "postgresql",
    "mongodb": "mongodb",
    "mongod": "mongodb",
    "redis": "redis",
    "http": "http",
    "http-proxy": "http",
    "https": "https",
    "ssl/http": "https",
}

DEFAULT = ServiceInfo(
    "other",
    "其他對外服務",
    "low",
    "報告顯示此連接埠有服務回應。不明的對外服務可能是遺忘的設備或測試系統。",
    "確認這是什麼服務、誰負責；不需要對外就關閉轉送，需要則保持更新並限制來源。",
)


def classify(port: int, nmap_name: str = "", tunnel: str = "") -> ServiceInfo:
    name = (nmap_name or "").lower()
    if tunnel == "ssl" and name == "http":
        name = "https"
    key = NMAP_NAMES.get(name) or PORTS.get(port)
    if key in ("http", "https") and PORTS.get(port) not in (None, "http", "https"):
        key = PORTS[port]  # e.g. a NAS admin page on 5001 is reported by nmap as plain "http"
    return SERVICES.get(key, DEFAULT) if key else DEFAULT
