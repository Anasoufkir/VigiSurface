from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field, field_validator


class Severity(str, Enum):
    critique = "critique"
    haute = "haute"
    moyenne = "moyenne"
    basse = "basse"
    info = "info"


SEVERITY_ORDER = {
    Severity.critique: 0,
    Severity.haute: 1,
    Severity.moyenne: 2,
    Severity.basse: 3,
    Severity.info: 4,
}


class Status(str, Enum):
    vulnerable = "Vulnérable"
    non_confirme = "Non confirmé"
    constat = "Constat"


class Mode(str, Enum):
    passif = "passif"
    actif = "actif"


class Finding(BaseModel):
    category: str
    severity: Severity
    title: str
    detail: str = ""
    recommendation: str = ""
    status: Status = Status.constat
    asset: str = ""
    cves: list[str] = Field(default_factory=list)
    kev: bool = False
    epss: float | None = None

    @field_validator("status", mode="before")
    @classmethod
    def _legacy_status(cls, v):
        return "Non confirmé" if v == "À vérifier" else v

    @property
    def confirmed(self) -> bool:
        return self.status != Status.non_confirme

    def sort_key(self) -> tuple:
        return (
            SEVERITY_ORDER[self.severity],
            0 if self.kev else 1,
            0 if self.status == Status.vulnerable else 1,
            -(self.epss or 0.0),
        )


class Service(BaseModel):
    ip: str
    port: int
    protocol: str = "tcp"
    name: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    cpes: list[str] = Field(default_factory=list)
    source: str = "nmap"


class ScanResult(BaseModel):
    scan_id: str
    target: str
    mode: Mode
    started_at: datetime
    finished_at: datetime | None = None
    authorization_ref: str | None = None
    client: str | None = None
    ips: list[str] = Field(default_factory=list)
    ips_scanned: list[str] = Field(default_factory=list)
    ips_excluded: list[str] = Field(default_factory=list)
    services: list[Service] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    subdomains: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    internal_servers: list[str] = Field(default_factory=list)
    score: int = 100
    grade: str = "A"

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: f.sort_key())

    def confirmed_findings(self) -> list[Finding]:
        return [f for f in self.sorted_findings() if f.confirmed]

    def unconfirmed_findings(self) -> list[Finding]:
        return [f for f in self.sorted_findings() if not f.confirmed]

    def counts(self) -> dict[str, int]:
        out = {s.value: 0 for s in Severity}
        for f in self.findings:
            if f.confirmed:
                out[f.severity.value] += 1
        return out
