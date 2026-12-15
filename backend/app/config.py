"""Application settings loaded from environment variables."""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent.parent  # mailtrace/
DATA_DIR = BASE_DIR / "data"
EVIDENCE_DIR = DATA_DIR / "evidence"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="", env_file=".env", extra="ignore")

    # --- General ---
    app_name: str = "MailTrace"
    app_version: str = "0.1.0"
    debug: bool = False

    # --- Security ---
    secret_key: str = "change-me-please"

    # --- Database ---
    database_url: str = "sqlite:///data/mailtrace.db"

    # --- Offline mode ---
    offline_mode: bool = False

    # --- GeoIP ---
    geoip_db_path: str = str(DATA_DIR / "GeoLite2-City.mmdb")
    geoip_asn_db_path: str = str(DATA_DIR / "GeoLite2-ASN.mmdb")
    ip_api_key: str = ""
    ip_api_base_url: str = "http://ip-api.com/json"

    # --- Tor ---
    tor_exit_list_url: str = "https://check.torproject.org/torbulkexitlist"
    tor_exit_cache: str = str(DATA_DIR / "tor_exit_list.txt")

    # --- DNS / auth ---
    dns_timeout: int = 3
    dns_cache_ttl: int = 300
    trusted_relays: str = "mailtrace.example.com,mx.google.com,protection.outlook.com"

    # --- Scoring ---
    rule_weight: float = 0.6
    ml_weight: float = 0.4

    # --- Privacy ---
    mask_pii: bool = False
    retention_days: int = 90

    # --- Brand list ---
    brands_file: str = str(Path(__file__).resolve().parent / "data" / "brands.json")

    # --- Frontend dev proxy ---
    vite_api_base: str = "http://localhost:8000"
    frontend_url: str = "http://localhost:5173"

    # --- Google OAuth2 (Gmail API) ---
    google_client_id: str = ""
    google_client_secret: str = ""
    google_redirect_uri: str = "http://localhost:8000/api/mailbox/google/callback"

    # --- Derived helpers ---
    @property
    def trusted_relays_list(self) -> list[str]:
        return [h.strip().lower() for h in self.trusted_relays.split(",") if h.strip()]

    def ensure_dirs(self) -> None:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
        Path(self.tor_exit_cache).parent.mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    s.ensure_dirs()
    return s


def load_brands(path: str | Path | None = None) -> list[str]:
    """Load brand list from JSON. Returns [] on failure."""
    p = Path(path) if path else Path(get_settings().brands_file)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return [str(b).lower() for b in data]
        if isinstance(data, dict) and "brands" in data:
            return [str(b).lower() for b in data["brands"]]
    except Exception:
        pass
    return []


def load_execs(path: str | Path | None = None) -> list[str]:
    p = Path(path) if path else Path(__file__).resolve().parent / "data" / "execs.json"
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return [str(e).lower() for e in data]
    except Exception:
        pass
    return []


def load_json(path: str | Path) -> Any:
    p = Path(path)
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None


def save_json(path: str | Path, data: Any) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")


def load_ip_fixtures(path: str | Path | None = None) -> list[dict[str, Any]]:
    """Load IP fixtures for offline mode testing. Returns [] on failure.

    Each fixture dict includes an 'ip' key for easy lookup.
    """
    p = Path(path) if path else Path(__file__).resolve().parent / "data" / "ip_fixtures.json"
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            if "ips" in data:
                ips_data = data["ips"]
                if isinstance(ips_data, dict):
                    # Add IP to each fixture dict so consumers can lookup by ip key
                    return [{"ip": ip, **info} for ip, info in ips_data.items()]
                return ips_data
            # Direct dict format - add 'ip' key to each
            return [{"ip": k, **v} if isinstance(v, dict) else {"ip": k, "value": v} for k, v in data.items()]
    except Exception:
        pass
    return []
