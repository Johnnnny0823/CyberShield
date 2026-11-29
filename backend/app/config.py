"""Runtime configuration. All values come from environment (prefix CS_) or the repo .env file."""

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="CS_",
        env_file=(str(REPO_ROOT / ".env"),),
        extra="ignore",
    )

    # No credentials in code: real URLs must come from the environment / .env.
    database_url: str = "postgresql+psycopg://localhost:5433/cybershield"
    admin_database_url: str = "postgresql+psycopg://localhost:5433/cybershield"

    cookie_secure: bool = True
    session_hours: int = 12
    login_max_failures: int = 5
    login_window_minutes: int = 15
    login_ip_max_failures: int = 20  # across all accounts from one client address (password spraying)

    # Account security (ADR-033)
    password_min_length: int = 15  # NIST SP 800-63B-4 §3.1.1.2 single-factor minimum
    password_min_length_with_mfa: int = 8  # same section: passwords used only as part of MFA
    mfa_encryption_key: str = ""  # 32 random bytes, base64url; empty = two-step verification unavailable
    invite_hours: int = 24
    # First-run web setup (PRODUCT_USABILITY_REVIEW §9): one-time code printed by setup.ps1 / setup.sh.
    # Only usable while no user exists; empty = web setup disabled (use the CLI).
    setup_code: str = ""
    # Single-admin companies: self-confirmation of a non-rescannable fix only after this many days (ADR-041)
    self_attest_cooldown_days: int = 3
    reset_hours: int = 1

    # Upload hard limits (ADR-015)
    max_text_bytes: int = 1_000_000
    max_archive_bytes: int = 10_000_000
    max_extracted_bytes: int = 50_000_000
    max_archive_members: int = 500
    max_compression_ratio: int = 100

    # Code scanning (ADR-007/008)
    scan_timeout_seconds: int = 120
    scan_output_max_bytes: int = 20_000_000
    # Local workspaces may only be scanned if they live under one of these roots (';'-separated).
    scan_workspace_roots: str = ""
    # Optional offline vulnerability DB directory for OSV-Scanner / Trivy. Empty = unavailable.
    offline_vuln_db_dir: str = ""

    # AI provider (ADR-010). Empty = deterministic template provider only.
    llm_provider: str = ""
    llm_api_key: str = ""
    llm_model: str = ""

    # Federation prototype (ADR-012)
    federation_node_tokens: str = ""  # "a:token1;b:token2;c:token3"
    federation_node_urls: str = ""  # "a:http://node-a:8100;..."

    # Origins allowed to call POST /api/browser/events cross-origin (the extension needs no host permission then).
    # Exact origins, ';'-separated, e.g. "chrome-extension://<id>". "chrome-extension://*" accepts any extension
    # origin: acceptable because the endpoint is write-only and authenticated by a device token.
    extension_origins: str = "chrome-extension://*"

    log_level: str = "INFO"

    @property
    def workspace_roots(self) -> list[Path]:
        return [Path(p).resolve() for p in self.scan_workspace_roots.split(";") if p.strip()]


def insecure_settings(s: "Settings") -> list[str]:
    """K4: refuse to run with the example placeholder secrets from .env.example."""
    problems = []
    for name in ("database_url", "admin_database_url", "federation_node_tokens", "mfa_encryption_key"):
        if "change-me" in (getattr(s, name) or "").lower():
            problems.append(f"CS_{name.upper()} still contains the .env.example placeholder 'change-me'")
    key = s.mfa_encryption_key
    if key and len(key.rstrip("=")) < 43:
        problems.append("CS_MFA_ENCRYPTION_KEY must be 32 random bytes, base64url encoded")
    return problems


@lru_cache
def get_settings() -> Settings:
    return Settings()
