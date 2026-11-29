"""Phishing message & URL static analysis (F2, H2; R5/R6). Purely lexical: never resolves or fetches.

Rule IDs are stable and referenced by tests and the evaluation dataset.
"""

import ipaddress
import json
import re
import unicodedata
from functools import lru_cache
from urllib.parse import unquote, urlsplit

import idna
import tldextract

from app.analyzers.base import AnalyzerResult, EvidenceDraft, FindingDraft
from app.config import REPO_ROOT
from app.intel import get_brands, get_intel

TOOL = "cybershield-message-url"
VERSION = "0.1.0"


@lru_cache
def _extractor() -> tldextract.TLDExtract:
    # suffix_list_urls=() -> bundled Public Suffix List snapshot only; no network (ADR-009, C10).
    return tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


URL_RE = re.compile(r"(?i)\b((?:h(?:tt|xx)ps?|ftp)\[?:\]?//[^\s<>\"'（）「」，。]+|www\.[^\s<>\"'（）「」，。]+)")

_RULES = json.loads((REPO_ROOT / "fixtures" / "rules" / "message_rules.json").read_text(encoding="utf-8"))
# Keyword lists are shared with the browser extension (ADR-024); edit fixtures/rules/message_rules.json only.
URGENCY: list[str] = _RULES["urgency"]
CREDENTIAL_VERBS: list[str] = _RULES["credential_verbs"]
CREDENTIAL_OBJECTS: list[str] = _RULES["credential_objects"]
PAYMENT: list[str] = _RULES["payment"]
INVEST: list[str] = _RULES["invest"]
ATTACH: list[str] = _RULES["attach"]
LINE_ADD: list[str] = _RULES["line_add"]
BILLING_PRETEXT: list[str] = _RULES["billing_pretext"]
CONTACT_CONTEXT: list[str] = _RULES["contact_context"]
CONTACT_HANDLE = re.compile(_RULES["contact_handle_pattern"])


_CRED = _RULES["credential_rule"]
_SENTENCE_BREAK = re.compile(_CRED["sentence_breaks"])


def _spans(sentence: str, words: list[str]) -> list[tuple[int, int, str]]:
    low = sentence.lower()
    out = []
    for w in words:
        start = low.find(w.lower())
        while start >= 0:
            out.append((start, start + len(w), w))
            start = low.find(w.lower(), start + 1)
    return out


def credential_request(text: str) -> list[str]:
    """ADR-036: verb + object in the same sentence, close together, not overlapping, not negated.

    Replaces "any verb anywhere + any object anywhere", which fired on e.g. "付款方式：信用卡 … 已確認設定者"
    and on "您的驗證碼為 …" (the verb 驗證 is part of the object 驗證碼).
    """
    hits: list[str] = []
    for sentence in _SENTENCE_BREAK.split(text):
        objs = _spans(sentence, CREDENTIAL_OBJECTS)
        verbs = [v for v in _spans(sentence, CREDENTIAL_VERBS) if not any(o[0] <= v[0] and v[1] <= o[1] for o in objs)]
        for vs, ve, vw in verbs:
            for os_, oe, ow in objs:
                if vs < oe and os_ < ve:  # overlapping spans
                    continue
                gap = os_ - ve if os_ >= ve else vs - oe
                if gap > _CRED["max_gap"]:
                    continue
                first = min(vs, os_)
                before = sentence[max(0, first - _CRED["lookback"]) : first].lower()
                if any(c.lower() in before for c in _CRED["negation_cues"]):
                    continue
                hits += [ow, vw]
    return list(dict.fromkeys(hits))


def contact_handles(text: str) -> list[str]:
    """Messaging-app handles (e.g. "@ab12cd34") with a contact word just before them ("聯繫客服：@…")."""
    out = []
    for m in CONTACT_HANDLE.finditer(text):
        before = text[max(0, m.start() - 20) : m.start()].lower()
        if any(c.lower() in before for c in CONTACT_CONTEXT):
            out.append(m.group(0))
    return out


CONFUSABLE_SCRIPTS = {"CYRILLIC", "GREEK", "ARMENIAN"}


def _contains_any(text: str, words: list[str]) -> list[str]:
    low = text.lower()
    return [w for w in words if w.lower() in low]


def _span(text: str, word: str) -> tuple[int, int]:
    i = text.lower().find(word.lower())
    return (i, i + len(word)) if i >= 0 else (0, 0)


def refang(u: str) -> str:
    return u.replace("hxxp", "http").replace("[:]", ":").replace("[.]", ".").replace("(.)", ".").rstrip(").,;!?」』】")


def _scripts(label: str) -> set[str]:
    out = set()
    for ch in label:
        if ch.isalpha():
            try:
                out.add(unicodedata.name(ch).split(" ")[0])
            except ValueError:
                out.add("UNKNOWN")
    return out


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


_HOMOGLYPH = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "7": "t", "@": "a", "$": "s"})


def _skeleton(s: str) -> str:
    return s.lower().translate(_HOMOGLYPH).replace("rn", "m").replace("vv", "w").replace("-", "")


class ParsedURL:
    def __init__(self, raw: str):
        self.raw = raw
        u = refang(raw)
        if u.lower().startswith("www."):
            u = "http://" + u
        self.url = u
        parts = urlsplit(u)
        self.scheme = parts.scheme.lower()
        self.userinfo = "@" in parts.netloc
        hostport = parts.netloc.rsplit("@", 1)[-1]
        self.port: int | None = None
        try:
            self.port = parts.port
        except ValueError:
            self.port = -1
        host = parts.hostname or hostport
        self.host_raw = host
        self.host_percent_encoded = "%" in hostport
        host = unquote(host).strip(".").lower()
        self.unicode_host = host
        self.ascii_host = host
        self.idn = False
        try:
            if any(ord(c) > 127 for c in host):
                self.ascii_host = idna.encode(host, uts46=True).decode("ascii")
                self.idn = True
            elif "xn--" in host:
                self.unicode_host = idna.decode(host)
                self.idn = True
        except idna.IDNAError:
            self.idn = True
        self.path = parts.path + (("?" + parts.query) if parts.query else "")
        self.ip: ipaddress._BaseAddress | None = None
        try:
            self.ip = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            # Decimal / hex integer IPv4 encodings, e.g. http://3232235777/
            if re.fullmatch(r"(0x[0-9a-f]+|\d{8,10})", host):
                try:
                    self.ip = ipaddress.ip_address(int(host, 0))
                except ValueError:
                    self.ip = None
        ext = _extractor()(self.ascii_host)
        if ext.suffix:
            self.registered = f"{ext.domain}.{ext.suffix}" if ext.domain else ext.suffix
            self.suffix = ext.suffix
            self.subdomain = ext.subdomain
        else:  # reserved / unknown TLD (e.g. .test, .example): fall back to last two labels
            labels = self.ascii_host.split(".")
            self.registered = ".".join(labels[-2:])
            self.suffix = labels[-1] if len(labels) > 1 else ""
            self.subdomain = ".".join(labels[:-2])
        self.registered_unicode = self.registered
        try:
            if "xn--" in self.registered:
                self.registered_unicode = idna.decode(self.registered)
        except idna.IDNAError:
            pass


def _ev(
    rule: str,
    source_type: str,
    location: str,
    content: str,
    excerpt: str,
    observation="fact",
    detail="",
    data_origin=None,
) -> EvidenceDraft:
    return EvidenceDraft(
        observation=observation,
        source_type=source_type,
        tool=TOOL,
        tool_version=VERSION,
        rule_id=rule,
        location=location,
        content=content,
        excerpt=excerpt,
        detail=detail,
        data_origin=data_origin,
    )


def max_edits(label: str) -> int:
    """Lookalike edit-distance budget scaled to length (ADR-039): 2 edits on a 4-letter label ("meta"→"moea")
    changed half the name and flagged 2.4% of the Tranco top-10k and 5 of 89 government sites."""
    return 1 if len(label) < 8 else 2


def _official_domains() -> set[str]:
    return {d for b in get_brands() for d in b["domains"]}


def analyze_url(raw: str, idx: int) -> tuple[list[FindingDraft], ParsedURL | None]:
    try:
        p = ParsedURL(raw)
    except Exception:  # malformed URL is itself a signal, but never crash the analysis
        return [
            FindingDraft(
                "URL-MALFORMED",
                "網址格式異常",
                "無法解析的網址格式，可能刻意混淆。",
                "請勿開啟此連結。",
                "low",
                "possible",
                [_ev("URL-MALFORMED", "url", f"url[{idx}]", raw, raw)],
                location_key=raw,
            )
        ], None
    intel = get_intel()
    out: list[FindingDraft] = []
    loc = f"url[{idx}]"
    ind = [("url", p.url[:500]), ("domain", p.registered)]

    def add(rule, title, desc, rec, sev, conf, detail="", observation="fact", data_origin=None, kev=False):
        out.append(
            FindingDraft(
                rule,
                title,
                desc,
                rec,
                sev,
                conf,
                [_ev(rule, "url", loc, p.url, p.url, observation, detail, data_origin)],
                indicators=ind,
                location_key=f"{rule}|{p.registered}",
                known_exploited=kev,
            )
        )

    if p.ip is not None:
        add(
            "URL-IP-HOST",
            "網址直接使用 IP 位址",
            f"主機為 IP 位址（{p.ip}），正規服務很少以此方式寄送登入連結。",
            "不要點擊；如需登入請自行輸入官方網址。",
            "high",
            "likely",
        )
    if p.userinfo:
        add(
            "URL-USERINFO",
            "網址含「@」帳號混淆",
            "網址中「@」前的文字會被瀏覽器忽略，常用來偽裝成可信網域。",
            "不要點擊；實際前往的是「@」之後的網域。",
            "high",
            "likely",
            detail=f"實際主機：{p.ascii_host}",
        )
    if p.idn:
        scripts = _scripts(p.unicode_host.replace(".", ""))
        mixed = "LATIN" in scripts and bool(scripts & CONFUSABLE_SCRIPTS)
        add(
            "URL-IDN-HOMOGRAPH" if mixed else "URL-IDN",
            "網域混用不同文字系統（同形異義攻擊）" if mixed else "國際化網域（Punycode）",
            f"顯示網域：{p.unicode_host}；實際編碼：{p.ascii_host}。"
            + ("拉丁字母與其他文字混用，常用於仿冒。" if mixed else ""),
            "請比對實際編碼網域是否為官方網域。",
            "high" if mixed else "medium",
            "likely" if mixed else "possible",
        )
    if p.host_percent_encoded:
        add(
            "URL-ENCODED-HOST",
            "主機名稱含百分比編碼",
            "主機名稱被編碼，可能用於規避檢查。",
            "不要點擊。",
            "medium",
            "likely",
        )
    if p.scheme == "http":
        add(
            "URL-NO-TLS",
            "未使用 HTTPS",
            "連線未加密；登入或付款頁面不應使用 HTTP。",
            "不要在此頁輸入任何資料。",
            "low",
            "confirmed",
        )
    if p.port not in (None, 80, 443):
        add(
            "URL-NONSTD-PORT",
            "使用非標準連接埠",
            f"連接埠 {p.port}。",
            "確認是否為企業內部已知服務。",
            "medium",
            "possible",
        )
    if p.registered in intel.shorteners:
        add(
            "URL-SHORTENER",
            "短網址：無法得知最終目的地",
            "系統不會展開短網址（不連線），因此無法判斷實際目的地。",
            "請向寄件者索取完整網址，或於隔離環境由專人檢查。",
            "low",
            "unknown",
            observation="unknown",
        )
    if p.suffix.split(".")[-1] in intel.heuristic_tlds:
        add(
            "URL-HEURISTIC-TLD",
            "頂級網域屬啟發式關注清單",
            f".{p.suffix} 位於本地啟發式清單（fixture，非信譽判定）。",
            "搭配其他證據判斷。",
            "low",
            "possible",
            observation="inference",
            data_origin="fixture",
        )
    sub_labels = [x for x in p.subdomain.split(".") if x]
    if len(sub_labels) >= 4:
        add(
            "URL-MANY-SUBDOMAINS",
            "子網域層數過多",
            f"子網域有 {len(sub_labels)} 層，常用來把可信字樣藏在前段。",
            "以最後的註冊網域判斷：" + p.registered,
            "medium",
            "possible",
        )
    if len(p.url) > 200:
        add("URL-LONG", "網址異常冗長", f"長度 {len(p.url)} 字元。", "搭配其他證據判斷。", "info", "possible")

    hit = intel.lookup_domain(p.registered)
    if hit:
        add(
            "INTEL-DOMAIN-MATCH",
            "網域命中本地威脅情資（fixture）",
            f"類別：{hit.category}；來源：{hit.source}（本地測試情資，非真實 feed）。",
            "封鎖此網域並通知可能收到相同訊息的同仁。",
            "high",
            "likely",
            data_origin="fixture",
        )

    official = _official_domains()
    if p.registered not in official and p.ip is None:
        reg_label = p.registered.split(".")[0]
        for brand in get_brands():
            for od in brand["domains"]:
                od_label = od.split(".")[0]
                if len(od_label) < 4:
                    continue
                if reg_label != od_label and (
                    _levenshtein(reg_label, od_label) <= max_edits(od_label)
                    or _skeleton(reg_label) == _skeleton(od_label)
                ):
                    add(
                        "URL-LOOKALIKE",
                        f"仿冒網域：近似 {od}",
                        f"註冊網域 {p.registered} 與 {brand['name']} 官方網域 {od} 高度相似。",
                        f"不要點擊；{brand['name']} 官方網域為 {', '.join(brand['domains'])}。",
                        "high",
                        "likely",
                        detail=f"brand={brand['name']}",
                    )
                    break
            hay = f"{p.subdomain}.{p.path}".lower()
            kw = next((k for k in brand["keywords"] if k.isascii() and len(k) >= 4 and k in hay), None)
            if kw and not any(f.rule_id == "URL-LOOKALIKE" for f in out):
                add(
                    "URL-BRAND-IN-SUBDOMAIN",
                    f"非官方網域中出現品牌字樣「{kw}」",
                    f"品牌字樣出現在子網域或路徑，但註冊網域是 {p.registered}，不屬於 {brand['name']}。",
                    "以註冊網域判斷真偽；不要輸入帳密。",
                    "high",
                    "likely",
                    detail=f"brand={brand['name']}",
                )
    return out, p


def analyze_message(text: str, sender: str = "", channel: str = "other") -> AnalyzerResult:
    findings: list[FindingDraft] = []
    limitations = [
        "僅進行靜態文字與網址結構分析；未連線查詢網址、未展開短網址、未查詢即時信譽。",
        "威脅情資為本地 fixture（測試資料），非真實情資來源。",
        "未偵測到規則特徵不代表訊息安全。",
    ]
    if channel == "line":
        limitations.append("LINE 內容僅限使用者主動轉傳，系統無法讀取私人聊天。")

    raw_urls = [m.group(1) for m in URL_RE.finditer(text)]
    seen: set[str] = set()
    parsed: list[ParsedURL] = []
    for i, u in enumerate(raw_urls[:50]):
        if u in seen:
            continue
        seen.add(u)
        fs, p = analyze_url(u, i)
        findings.extend(fs)
        if p:
            parsed.append(p)
    if len(raw_urls) > 50:
        limitations.append(f"訊息含 {len(raw_urls)} 個網址，只分析前 50 個。")

    def text_finding(rule, title, desc, rec, sev, conf, words, observation="fact"):
        start, end = _span(text, words[0])
        findings.append(
            FindingDraft(
                rule,
                title,
                desc,
                rec,
                sev,
                conf,
                [
                    _ev(
                        rule,
                        "message",
                        f"text[{start}:{end}]",
                        text[start:end] or words[0],
                        text[max(0, start - 60) : end + 60],
                        observation,
                        detail="命中：" + "、".join(words[:8]),
                    )
                ],
                location_key=rule,
            )
        )

    if w := _contains_any(text, URGENCY):
        text_finding(
            "MSG-URGENCY",
            "製造急迫感",
            "訊息以時間壓力或停權威脅促使立即行動，是社交工程常見手法。",
            "先暫停，透過官方管道（自行查詢的電話或網址）確認。",
            "medium",
            "likely",
            w,
        )
    if cred := credential_request(text):
        text_finding(
            "MSG-CREDENTIAL-REQUEST",
            "要求提供帳密或敏感資料",
            "訊息要求輸入或提供密碼、驗證碼、卡號等；正規機構不會以訊息索取。",
            "不要提供；若已提供，立即變更密碼並通報。",
            "high",
            "likely",
            cred,
        )
    if w := _contains_any(text, PAYMENT):
        text_finding(
            "MSG-PAYMENT-PRESSURE",
            "涉及匯款或付款要求",
            "要求轉帳、補繳或購買點數，是常見詐騙手法。",
            "以已知聯絡方式向對方確認，切勿依訊息指示付款。",
            "medium",
            "likely",
            w,
        )
    if w := _contains_any(text, INVEST):
        text_finding(
            "MSG-INVEST-SCAM",
            "投資詐騙常見話術",
            "出現保證獲利、帶單、飆股等話術。",
            "不加入不明投資群組；可撥打 165 反詐騙專線諮詢。",
            "high",
            "likely",
            w,
        )
    if w := _contains_any(text, ATTACH):
        text_finding(
            "MSG-ATTACHMENT-LURE",
            "誘導開啟附件或下載檔案",
            "提及壓縮檔、執行檔或 HTML 附件。",
            "勿開啟；交由資安人員於隔離環境檢查。",
            "low",
            "possible",
            w,
        )
    if w := _contains_any(text, LINE_ADD):
        text_finding(
            "MSG-LINE-ADD-FRIEND",
            "要求加入 LINE 好友或群組",
            "引導轉移到私人通訊管道，常見於投資與求職詐騙。",
            "確認對方身分後再互動。",
            "medium",
            "possible",
            w,
        )
    # ADR-035: derived from a real "duplicate order / auto-renewal -> contact customer service on LINE" scam e-mail.
    handles = contact_handles(text)
    if handles:
        text_finding(
            "MSG-OFFPLATFORM-CONTACT",
            "要求透過私人通訊帳號聯繫客服",
            "訊息請你用通訊軟體帳號（例如 LINE ID）聯繫「客服」，把對話帶離官方管道；正規企業的客服通常在官網或 App 內。",
            "不要加對方帳號；自行到官網或 App 查詢客服管道。",
            "low",  # official shop LINE accounts are common in Taiwan; the strong signal is the combination below
            "possible",
            handles,
        )
    pretext = _contains_any(text, BILLING_PRETEXT)
    if pretext:
        text_finding(
            "MSG-BILLING-PRETEXT",
            "以訂單、扣款或續約異常為由",
            "訊息聲稱重複訂購、自動續期或扣款設定有誤。這類說法本身也可能出現在正常通知中，需搭配其他訊號判斷。",
            "自行登入官網或 App 查看訂單，不要依訊息指示操作。",
            "low",
            "possible",
            pretext,
            observation="inference",
        )
    lure = handles or _contains_any(text, LINE_ADD) or _contains_any(text, PAYMENT)
    if pretext and lure:
        text_finding(
            "MSG-REFUND-SCAM-PATTERN",
            "假訂單／扣款錯誤並引導私下聯繫或付款",
            "訊息同時以訂單或扣款異常製造損失恐懼，並引導你私下聯繫「客服」或操作付款，"
            "符合「解除分期付款」類詐騙的典型開場（接著常要求操作 ATM、網銀或提供卡號與驗證碼）。",
            "不要聯繫、不要操作 ATM 或網銀；自行到官網或 App 確認訂單，或撥打 165 反詐騙專線。",
            "high",
            "likely",
            pretext + list(lure),
            observation="inference",
        )

    # Brand claim vs. link destination mismatch (cross-signal, observation=inference).
    low = text.lower()
    # The sender's display name ("臺灣知識庫 <notify@…>") is also a brand claim.
    sender_low = sender.lower()
    for brand in get_brands():
        kw = next((k for k in brand["keywords"] if k.lower() in low or k.lower() in sender_low), None)
        if not kw:
            continue
        foreign = [p for p in parsed if p.registered not in brand["domains"]]
        if parsed and len(foreign) == len(parsed):
            start, end = _span(text, kw)
            findings.append(
                FindingDraft(
                    "MSG-BRAND-MISMATCH",
                    f"自稱「{brand['name']}」但連結不屬於其官方網域",
                    f"訊息提到 {kw}，但所有連結指向：{', '.join(sorted({p.registered for p in foreign}))}。",
                    f"{brand['name']} 官方網域：{', '.join(brand['domains'])}。請自行輸入官方網址。",
                    "high",
                    "likely",
                    [
                        _ev(
                            "MSG-BRAND-MISMATCH",
                            "message",
                            f"text[{start}:{end}]",
                            kw,
                            text[max(0, start - 60) : end + 60],
                            "inference",
                            detail=f"claimed={brand['name']}",
                        )
                    ],
                    location_key=f"MSG-BRAND-MISMATCH|{brand['name']}",
                )
            )
        if sender and "@" in sender:
            sdomain = sender.rsplit("@", 1)[1].strip(" >").lower()
            sreg = ParsedURL("http://" + sdomain).registered if sdomain else ""
            if sreg and sreg not in brand["domains"]:
                findings.append(
                    FindingDraft(
                        "MSG-SENDER-MISMATCH",
                        f"寄件者網域與自稱品牌「{brand['name']}」不符",
                        f"寄件者網域為 {sreg}。註：寄件者欄位可偽造，此項僅為訊號而非 SPF/DKIM 驗證結果。",
                        "檢查完整信件標頭或詢問 IT。",
                        "medium",
                        "possible",
                        [_ev("MSG-SENDER-MISMATCH", "message", "sender", sender, sender, "inference")],
                        indicators=[("domain", sreg)],
                        location_key=f"MSG-SENDER-MISMATCH|{sreg}",
                    )
                )
    if sender:
        limitations.append("未驗證 SPF/DKIM/DMARC（需信件原始標頭與授權的郵件整合）。")
    return AnalyzerResult(
        findings=findings,
        limitations=limitations,
        meta={
            "url_count": len(raw_urls),
            "channel": channel,
            "urls": [{"registered": p.registered, "host": p.ascii_host} for p in parsed],
        },
    )
