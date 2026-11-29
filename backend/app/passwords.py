"""Password policy following NIST SP 800-63B-4 §3.1.1.2 (read 2026-11-29; ADR-033).

- minimum 15 characters when the password is the only factor; minimum 8 when the account uses two-step
  verification ("passwords that are only used as part of multi-factor authentication ... a minimum of eight");
  each Unicode code point counts as one character; at least 64 allowed (we allow 256);
- NO composition rules and NO periodic expiry;
- the ENTIRE password is compared against a blocklist (not substrings): common/breached passwords, service- and
  account-specific values, and whole-password repetitions or sequences;
- NFC normalisation before hashing (applied in app.security).
"""

import unicodedata
from functools import lru_cache

from app.config import REPO_ROOT, get_settings

MAX_LENGTH = 256
BLOCKLIST_FILE = REPO_ROOT / "fixtures" / "security" / "common_passwords.txt"
SERVICE_WORDS = ("cybershield", "cybershield ai", "cybershieldai", "cybershield-ai")
_SEQUENCES = (
    "0123456789012345678901234567890",
    "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz",
    "qwertyuiopasdfghjklzxcvbnmqwertyuiopasdfghjklzxcvbnm",
    "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p",
)


def normalize(password: str) -> str:
    return unicodedata.normalize("NFC", password)


@lru_cache
def _blocklist() -> frozenset[str]:
    if not BLOCKLIST_FILE.exists():
        return frozenset()
    return frozenset(line.strip() for line in BLOCKLIST_FILE.read_text(encoding="utf-8").splitlines() if line.strip())


def _is_repetition_or_sequence(p: str) -> bool:
    if len(set(p)) == 1:
        return True
    for unit in range(2, 5):  # whole password is a short unit repeated, e.g. "abcabcabcabcabc"
        if len(p) % unit == 0 and p[:unit] * (len(p) // unit) == p:
            return True
    for seq in _SEQUENCES:
        if p in seq or p in seq[::-1]:
            return True
    return False


def min_length(with_mfa: bool) -> int:
    s = get_settings()
    return s.password_min_length_with_mfa if with_mfa else s.password_min_length


def single_factor_ok(password: str) -> bool:
    """True if the password is long enough to be the ONLY factor (used when two-step verification is removed)."""
    return len(normalize(password)) >= get_settings().password_min_length


def check(password: str, *, context: tuple[str, ...] = (), with_mfa: bool = False) -> list[str]:
    """Return reasons the password is rejected (empty list = acceptable). Messages are user-facing (zh-TW)."""
    p = normalize(password)
    minimum = min_length(with_mfa)
    errors: list[str] = []
    if len(p) < minimum:
        extra = "（已啟用兩步驟驗證）" if with_mfa else "；啟用兩步驟驗證後可縮短為 8 個字元"
        errors.append(f"密碼至少需要 {minimum} 個字元（目前 {len(p)} 個）{extra}。")
    if len(p) > MAX_LENGTH:
        errors.append(f"密碼最多 {MAX_LENGTH} 個字元。")
    low = p.lower()
    if low.strip() and len(p) >= minimum:
        ctx = {c.strip().lower() for c in context if c and c.strip()}
        ctx |= {c.split("@")[0] for c in ctx if "@" in c}
        if low in _blocklist():
            errors.append("這個密碼出現在常見或外洩密碼清單中，請換一個。")
        elif low in ctx or low in SERVICE_WORDS:
            errors.append("密碼不能直接使用你的電子郵件、名稱或系統名稱。")
        elif _is_repetition_or_sequence(low):
            errors.append("密碼不能只是重複或連續的字元（例如 aaaa… 或 1234…）。")
    return errors
