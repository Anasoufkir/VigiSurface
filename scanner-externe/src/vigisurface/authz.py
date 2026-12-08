from __future__ import annotations

import ipaddress
import re
from datetime import date
from pathlib import Path

import yaml
from pydantic import BaseModel, Field, field_validator


class AuthorizationError(Exception):
    pass


class Authorization(BaseModel):
    reference: str
    client: str
    domaines: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    debut: date
    fin: date
    signee: bool = False
    document: str = ""

    @field_validator("reference")
    @classmethod
    def _ref(cls, v: str) -> str:
        v = v.strip().upper()
        if not v.startswith("AUT-"):
            raise ValueError("la référence doit commencer par AUT-")
        return v

    @field_validator("domaines")
    @classmethod
    def _domains(cls, v: list[str]) -> list[str]:
        return [normalize_host(d) for d in v]

    @field_validator("ips")
    @classmethod
    def _ips(cls, v: list[str]) -> list[str]:
        out = []
        for item in v:
            net = ipaddress.ip_network(item.strip(), strict=False)
            if net.num_addresses > 256:
                raise ValueError(f"plage trop large : {item} (256 adresses max)")
            out.append(str(net))
        return out

    def is_valid_on(self, day: date) -> bool:
        return self.signee and self.debut <= day <= self.fin

    def inactive_reason(self, day: date) -> str:
        reasons = []
        if not self.signee:
            reasons.append("non signée")
        if day < self.debut:
            reasons.append("pas encore commencée")
        if day > self.fin:
            reasons.append("expirée")
        if not self.ips:
            reasons.append("aucune IP : ports non scannés")
        return ", ".join(reasons)

    def covers_domain(self, host: str) -> bool:
        host = normalize_host(host)
        for d in self.domaines:
            if d == host:
                return True
            if d.startswith("*.") and host.endswith(d[1:]) and host != d[2:]:
                return True
        return False

    def covers_ip(self, ip: str) -> bool:
        addr = ipaddress.ip_address(ip)
        return any(addr in ipaddress.ip_network(n) for n in self.ips)


def normalize_host(value: str) -> str:
    v = value.strip().lower()
    for prefix in ("https://", "http://"):
        if v.startswith(prefix):
            v = v[len(prefix):]
    return v.split("/")[0].split(":")[0].rstrip(".")


HOST_RE = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}(?<!-)\.)+[a-z]{2,63}$")


def validate_target(value: str) -> str:
    host = normalize_host(value)
    if is_ip(host):
        addr = ipaddress.ip_address(host)
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved:
            raise ValueError(f"adresse non publique refusée : {host}")
        return host
    if not HOST_RE.match(host):
        raise ValueError(f"cible invalide : {value!r}")
    return host


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


class AuthorizationStore:
    def __init__(self, path: Path):
        self.path = path

    def load(self) -> list[Authorization]:
        if not self.path.exists():
            return []
        raw = yaml.safe_load(self.path.read_text(encoding="utf-8")) or []
        return [Authorization.model_validate(item) for item in raw]

    def save(self, items: list[Authorization]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        data = [i.model_dump(mode="json") for i in items]
        self.path.write_text(
            yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8"
        )

    def add(self, auth: Authorization) -> None:
        items = [i for i in self.load() if i.reference != auth.reference]
        items.append(auth)
        self.save(items)

    def remove(self, reference: str) -> bool:
        items = self.load()
        kept = [i for i in items if i.reference != reference.upper()]
        self.save(kept)
        return len(kept) != len(items)

    def find_for_target(self, target: str, day: date | None = None) -> Authorization:
        return pick_authorization(self.load(), target, day)


def pick_authorization(auths: list[Authorization], target: str, day: date | None = None) -> Authorization:
    day = day or date.today()
    target = normalize_host(target)
    candidates = []
    for a in auths:
        covered = a.covers_ip(target) if is_ip(target) else a.covers_domain(target)
        if covered:
            candidates.append(a)
    if not candidates:
        raise AuthorizationError(f"aucune autorisation ne couvre {target}")
    valid = [a for a in candidates if a.is_valid_on(day)]
    if not valid:
        refs = ", ".join(a.reference for a in candidates)
        raise AuthorizationError(
            f"autorisation(s) {refs} non signée(s) ou hors période pour {target}"
        )
    return valid[0]


class DbAuthorizationStore:
    """Autorisations en base. Une révocation est conservée (preuve), jamais effacée."""

    def __init__(self, settings, client_id: int | None = None):
        self.settings = settings
        self.client_id = client_id

    @staticmethod
    def to_model(row) -> Authorization:
        return Authorization(reference=row.reference, client=row.client_nom, domaines=row.domaines or [],
                             ips=row.ips or [], debut=row.debut, fin=row.fin, signee=row.signee,
                             document=row.document or "")

    def rows(self, include_revoked: bool = False):
        from sqlalchemy import or_, select

        from .db import session_scope
        from .db.models import Autorisation

        with session_scope(self.settings) as s:
            q = select(Autorisation).order_by(Autorisation.reference)
            if not include_revoked:
                q = q.where(Autorisation.revoquee_le.is_(None))
            if self.client_id is not None:
                q = q.where(or_(Autorisation.client_id == self.client_id, Autorisation.client_id.is_(None)))
            return list(s.scalars(q))

    def load(self) -> list[Authorization]:
        return [self.to_model(r) for r in self.rows()]

    def add(self, auth: Authorization, client_id: int | None = None) -> None:
        from sqlalchemy import select

        from .db import session_scope
        from .db.models import Autorisation

        with session_scope(self.settings) as s:
            row = s.scalar(select(Autorisation).where(Autorisation.reference == auth.reference))
            if row is None:
                row = Autorisation(reference=auth.reference)
                s.add(row)
            row.client_id = client_id if client_id is not None else self.client_id
            row.client_nom = auth.client
            row.domaines, row.ips = auth.domaines, auth.ips
            row.debut, row.fin, row.signee, row.document = auth.debut, auth.fin, auth.signee, auth.document
            row.revoquee_le = None

    def remove(self, reference: str) -> bool:
        from datetime import datetime, timezone

        from sqlalchemy import select

        from .db import session_scope
        from .db.models import Autorisation

        with session_scope(self.settings) as s:
            row = s.scalar(select(Autorisation).where(Autorisation.reference == reference.upper(),
                                                      Autorisation.revoquee_le.is_(None)))
            if row is None:
                return False
            row.revoquee_le = datetime.now(timezone.utc)
            return True

    def find_for_target(self, target: str, day: date | None = None) -> Authorization:
        return pick_authorization(self.load(), target, day)
