"""All settings come from environment variables. Nothing secret has a usable default."""

import os
from dataclasses import dataclass, field


def _bool(name: str, default: bool) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


def _int(name: str, default: int) -> int:
    return int(os.environ.get(name, default))


@dataclass(frozen=True)
class Settings:
    database_url: str = os.environ.get("DATABASE_URL", "postgresql+psycopg://jvt:jvt@localhost:5432/jvt")
    secret_key: str = os.environ.get("JVT_SECRET_KEY", "")
    encryption_keys: str = os.environ.get("JVT_ENCRYPTION_KEYS", "")
    public_url: str = os.environ.get("JVT_PUBLIC_URL", "http://localhost:8080").rstrip("/")
    cookie_secure: bool = _bool("JVT_COOKIE_SECURE", True)
    demo_mode: bool = _bool("DEMO_MODE", False)
    allow_signup: bool = _bool("JVT_ALLOW_SIGNUP", True)
    # git hosts a demo user may clone from; empty = any public host
    repo_host_allowlist: tuple[str, ...] = field(
        default_factory=lambda: tuple(
            h.strip() for h in os.environ.get("REPO_HOST_ALLOWLIST", "").split(",") if h.strip()
        )
    )
    work_dir: str = os.environ.get("JVT_WORK_DIR", "/work")
    data_dir: str = os.environ.get("JVT_DATA_DIR", "/data")
    rules_dir: str = os.environ.get("JVT_RULES_DIR", "/opt/jvt/rules")
    trivy_cache_dir: str = os.environ.get("TRIVY_CACHE_DIR", "/cache/trivy")
    max_repo_mb: int = _int("MAX_REPO_MB", 200)
    max_upload_mb: int = _int("MAX_UPLOAD_MB", 200)
    scan_timeout_s: int = _int("SCAN_TIMEOUT_S", 600)
    engine_timeout_s: int = _int("ENGINE_TIMEOUT_S", 300)
    worker_concurrency: int = _int("WORKER_CONCURRENCY", 1)
    # per-org limits (0 = unlimited)
    limit_projects: int = _int("LIMIT_PROJECTS", 0)
    limit_scans_per_day: int = _int("LIMIT_SCANS_PER_DAY", 0)
    retention_days: int = _int("RETENTION_DAYS", 0)
    ai_daily_cap: int = _int("AI_DAILY_CAP", 200)
    allow_private_ai_url: bool = _bool("ALLOW_PRIVATE_AI_URL", True)
    zap_api_url: str = os.environ.get("ZAP_API_URL", "")
    zap_api_key: str = os.environ.get("ZAP_API_KEY", "")
    github_client_id: str = os.environ.get("GITHUB_OAUTH_CLIENT_ID", "")
    github_client_secret: str = os.environ.get("GITHUB_OAUTH_CLIENT_SECRET", "")
    resend_api_key: str = os.environ.get("RESEND_API_KEY", "")
    mail_from: str = os.environ.get("MAIL_FROM", "JenaVulnTrac <noreply@localhost>")
    log_level: str = os.environ.get("LOG_LEVEL", "INFO")

    @property
    def cookie_name(self) -> str:
        # __Host- prefix requires Secure; plain name for http test clients
        return "__Host-jvt_session" if self.cookie_secure else "jvt_session"


settings = Settings()
