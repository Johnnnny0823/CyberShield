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


@lru_cache
def get_settings() -> Settings:
    return Settings()
