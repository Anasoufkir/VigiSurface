from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    source_ip: str
    source_host: str
    nvd_api_key: str
    online: bool
    nmap_max_rate: int
    nmap_top_ports: int
    http_timeout: float
    database_url: str = ""
    redis_url: str = ""
    scan_window: str = "01:00-06:00"
    retention_months: int = 24
    base_url: str = "https://localhost:4443"
    timezone: str = "Europe/Paris"
    test_mode: bool = False

    @property
    def authorizations_file(self) -> Path:
        return self.data_dir / "autorisations.yaml"

    @property
    def journal_file(self) -> Path:
        return self.data_dir / "journal.jsonl"

    @property
    def scans_dir(self) -> Path:
        return self.data_dir / "scans"

    @property
    def cache_dir(self) -> Path:
        return self.data_dir / "cache"

    @property
    def heartbeat_file(self) -> Path:
        return self.data_dir / "planificateur.battement"

    @property
    def db_url(self) -> str:
        return self.database_url or f"sqlite:///{self.data_dir / 'vigisurface.db'}"

    def window(self) -> tuple[int, int, int, int]:
        start, end = self.scan_window.split("-")
        sh, sm = (int(x) for x in start.split(":"))
        eh, em = (int(x) for x in end.split(":"))
        return sh, sm, eh, em


def get_settings() -> Settings:
    return Settings(
        data_dir=Path(_env("VS_DATA_DIR", "./data")).resolve(),
        source_ip=_env("VS_SOURCE_IP", "non renseignée"),
        source_host=_env("VS_SOURCE_HOST"),
        nvd_api_key=_env("VS_NVD_API_KEY"),
        online=_env("VS_OFFLINE", "0") != "1",
        nmap_max_rate=int(_env("VS_NMAP_MAX_RATE", "50")),
        nmap_top_ports=int(_env("VS_NMAP_TOP_PORTS", "1000")),
        http_timeout=float(_env("VS_HTTP_TIMEOUT", "10")),
        database_url=_env("VS_DATABASE_URL"),
        redis_url=_env("VS_REDIS_URL"),
        scan_window=_env("VS_FENETRE_SCAN", "01:00-06:00"),
        retention_months=int(_env("VS_RETENTION_MOIS", "24")),
        base_url=_env("VS_BASE_URL", "https://localhost:4443").rstrip("/"),
        timezone=_env("VS_FUSEAU", "Europe/Paris"),
        test_mode=_env("VS_MODE_TEST", "0") == "1",
    )
