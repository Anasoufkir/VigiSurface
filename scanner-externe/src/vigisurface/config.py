from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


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


def get_settings() -> Settings:
    return Settings(
        data_dir=Path(os.environ.get("VS_DATA_DIR", "./data")).resolve(),
        source_ip=os.environ.get("VS_SOURCE_IP", "non renseignée"),
        source_host=os.environ.get("VS_SOURCE_HOST", ""),
        nvd_api_key=os.environ.get("VS_NVD_API_KEY", ""),
        online=os.environ.get("VS_OFFLINE", "0") != "1",
        nmap_max_rate=int(os.environ.get("VS_NMAP_MAX_RATE", "50")),
        nmap_top_ports=int(os.environ.get("VS_NMAP_TOP_PORTS", "1000")),
        http_timeout=float(os.environ.get("VS_HTTP_TIMEOUT", "10")),
    )
