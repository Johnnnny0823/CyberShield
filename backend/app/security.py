"""Password hashing, tokens, hashing helpers and secret redaction (T1, T5, T12)."""

import hashlib
import logging
import re
import secrets
import unicodedata

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

_hasher = PasswordHasher()  # argon2id with library defaults (RFC 9106 low-memory profile)


def _nfc(password: str) -> str:
    # NIST SP 800-63B-4: normalise Unicode (NFC) before hashing. ASCII passwords are unchanged.
    return unicodedata.normalize("NFC", password)


def hash_password(password: str) -> str:
    return _hasher.hash(_nfc(password))


def verify_password(stored_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(stored_hash, _nfc(password))
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


# A pre-computed hash used to equalize timing when the user does not exist.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))


def burn_password_check(password: str) -> None:
    verify_password(_DUMMY_HASH, password)


def new_token() -> str:
    return secrets.token_urlsafe(32)  # 256 bits


def sha256_hex(data: str | bytes) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8", "surrogatepass")
    return hashlib.sha256(data).hexdigest()


# --------------------------------------------------------------------------------------------
# Redaction. Patterns are deliberately broad: a false redaction is cheap, a leaked secret is not.
# --------------------------------------------------------------------------------------------
_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "private_key",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"),
    ),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("sk_api_key", re.compile(r"\bsk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_\-]{16,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")),
    ("bearer", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-~+/]{12,}=*")),
    ("url_credentials", re.compile(r"(?i)(\b[a-z][a-z0-9+.\-]*://)[^\s/:@]+:[^\s/@]+@")),
    (
        "assignment",
        re.compile(
            r"(?i)\b([A-Za-z0-9_\-]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|"
            r"client[_-]?secret|auth)[A-Za-z0-9_\-]*)(\"?\s*[:=]\s*\"?)([^\s\"',}]{4,})"
        ),
    ),
]

REDACTED = "[REDACTED]"


def redact(text: str) -> str:
    if not text:
        return text
    out = text
    for name, pattern in _SECRET_PATTERNS:
        if name == "url_credentials":
            out = pattern.sub(lambda m: f"{m.group(1)}{REDACTED}@", out)
        elif name == "assignment":
            out = pattern.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", out)
        else:
            out = pattern.sub(REDACTED, out)
    return out


# Detection (as opposed to redaction) must be precise: code such as `password_hash: Mapped[str]` or
# `authorized: boolean` is not a secret. Found by dogfooding (docs/PROGRESS.md 2026-11-28).
_LITERAL_ASSIGNMENT = re.compile(
    r"(?i)\b[A-Za-z0-9_\-]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|client[_-]?secret)"
    r"[A-Za-z0-9_\-]*\"?\s*[:=]\s*[\"']([^\"'\s]{8,})[\"']"
)
_PLACEHOLDER = re.compile(
    r"(?i)^(\$\{.*\}|<.*>|\{\{.*\}\}|changeme|change-me.*|your[_-].*|x{4,}|\*{4,}|example.*|dummy.*|test.*)$"
)


def _looks_random(v: str) -> bool:
    classes = sum(bool(re.search(c, v)) for c in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    return classes >= 2 and not _PLACEHOLDER.match(v)


def contains_secret(text: str) -> list[str]:
    """Names of secret patterns found (used by analyzers as evidence, never the value)."""
    text = text or ""
    found = [name for name, p in _SECRET_PATTERNS if name != "assignment" and p.search(text)]
    if any(_looks_random(m.group(1)) for m in _LITERAL_ASSIGNMENT.finditer(text)):
        found.append("assignment")
    return found


def excerpt(text: str, start: int = 0, end: int | None = None, radius: int = 60, limit: int = 400) -> str:
    """Redacted, length-limited excerpt around [start, end)."""
    end = start if end is None else end
    lo = max(0, start - radius)
    hi = min(len(text), end + radius)
    snippet = text[lo:hi]
    snippet = redact(snippet)
    if len(snippet) > limit:
        snippet = snippet[:limit] + "…"
    return snippet


class RedactingFilter(logging.Filter):
    """Applied to every handler so that secrets never reach log sinks (T5)."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:  # pragma: no cover - malformed log call
            msg = str(record.msg)
        record.msg = redact(msg)
        record.args = ()
        return True


def configure_logging(level: str = "INFO") -> None:
    root = logging.getLogger()
    root.setLevel(level)
    if not root.handlers:
        root.addHandler(logging.StreamHandler())
    for h in root.handlers:
        if not any(isinstance(f, RedactingFilter) for f in h.filters):
            h.addFilter(RedactingFilter())
