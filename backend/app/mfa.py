"""TOTP two-step verification (RFC 6238 / RFC 4226) with encrypted secrets and one-time recovery codes (ADR-033).

No external service: codes come from any authenticator app (Google Authenticator, Microsoft Authenticator, ...).
Secrets are stored AES-256-GCM encrypted with CS_MFA_ENCRYPTION_KEY, so a database dump alone does not reveal them.
"""

import base64
import hashlib
import hmac
import io
import secrets
import struct
import time
from urllib.parse import quote

import segno
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.config import get_settings
from app.security import sha256_hex

ISSUER = "CyberShield AI"
DIGITS = 6
PERIOD = 30
WINDOW = 1  # accept the previous / next 30-second step for clock drift
RECOVERY_CODES = 10


class MfaNotConfigured(RuntimeError):
    pass


# ----------------------------------------------------------------------------- RFC 4226 / 6238
def hotp(secret: bytes, counter: int, digits: int = DIGITS, algo: str = "sha1") -> str:
    mac = hmac.new(secret, struct.pack(">Q", counter), algo).digest()
    offset = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code).zfill(digits)


def step_at(t: float | None = None) -> int:
    return int((time.time() if t is None else t) // PERIOD)


def verify_totp(secret: bytes, code: str, last_step: int | None, t: float | None = None) -> int | None:
    """Return the matched time step, or None. Steps <= last_step are refused (no replay of a used code)."""
    code = "".join(ch for ch in code if ch.isdigit())
    if len(code) != DIGITS:
        return None
    now = step_at(t)
    for step in range(now - WINDOW, now + WINDOW + 1):
        if last_step is not None and step <= last_step:
            continue
        if hmac.compare_digest(hotp(secret, step), code):
            return step
    return None


def new_secret() -> bytes:
    return secrets.token_bytes(20)  # 160 bits, RFC 4226 recommendation


def b32(secret: bytes) -> str:
    return base64.b32encode(secret).decode().rstrip("=")


def otpauth_uri(secret: bytes, account: str) -> str:
    label = quote(f"{ISSUER}:{account}", safe=":@")
    return f"otpauth://totp/{label}?secret={b32(secret)}&issuer={quote(ISSUER)}&algorithm=SHA1&digits={DIGITS}&period={PERIOD}"


def qr_svg(uri: str) -> str:
    buf = io.BytesIO()
    segno.make(uri, error="m").save(buf, kind="svg", scale=5, border=2, xmldecl=False, svgns=True)
    return buf.getvalue().decode()


# ----------------------------------------------------------------------------- secret encryption
def _key() -> bytes:
    raw = get_settings().mfa_encryption_key
    if not raw:
        raise MfaNotConfigured("CS_MFA_ENCRYPTION_KEY is not set")
    key = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    if len(key) != 32:
        raise MfaNotConfigured("CS_MFA_ENCRYPTION_KEY must be 32 bytes, base64url encoded")
    return key


def encrypt_secret(secret: bytes, user_id: str) -> str:
    nonce = secrets.token_bytes(12)
    ct = AESGCM(_key()).encrypt(nonce, secret, f"mfa:{user_id}".encode())  # bound to the user (no row swapping)
    return base64.urlsafe_b64encode(nonce + ct).decode()


def decrypt_secret(blob: str, user_id: str) -> bytes:
    raw = base64.urlsafe_b64decode(blob)
    return AESGCM(_key()).decrypt(raw[:12], raw[12:], f"mfa:{user_id}".encode())


def configured() -> bool:
    try:
        _key()
        return True
    except MfaNotConfigured:
        return False


# ----------------------------------------------------------------------------- recovery codes
_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"  # no 0/o/1/l/i


def new_recovery_codes() -> list[str]:
    out = []
    for _ in range(RECOVERY_CODES):
        s = "".join(secrets.choice(_ALPHABET) for _ in range(10))
        out.append(f"{s[:5]}-{s[5:]}")
    return out


def _norm_recovery(code: str) -> str:
    return "".join(ch for ch in code.lower() if ch in _ALPHABET)


def hash_recovery(code: str) -> str:
    # ~49 bits of entropy each and single use; SHA-256 is adequate (they are not user-chosen passwords).
    return sha256_hex("recovery:" + _norm_recovery(code))


def use_recovery(hashes: list[str], code: str) -> list[str] | None:
    """Return the remaining hashes if the code matched, else None."""
    if len(_norm_recovery(code)) != 10:
        return None
    h = hash_recovery(code)
    for stored in hashes:
        if hmac.compare_digest(stored, h):
            return [x for x in hashes if x != stored]
    return None


def fingerprint(secret: bytes) -> str:
    return hashlib.sha256(secret).hexdigest()[:8]
