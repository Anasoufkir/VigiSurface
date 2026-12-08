from __future__ import annotations

import os
from datetime import date, timedelta

import pytest

from vigisurface.authz import Authorization, DbAuthorizationStore
from vigisurface.config import get_settings

PG_URL = os.environ.get("VS_TEST_DATABASE_URL", "")


@pytest.fixture
def settings(tmp_path, monkeypatch):
    monkeypatch.setenv("VS_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("VS_OFFLINE", "1")
    monkeypatch.setenv("VS_SOURCE_IP", "198.51.100.7")
    monkeypatch.setenv("VS_TACHES_SYNCHRONES", "1")
    monkeypatch.setenv("VS_FENETRE_SCAN", "00:00-23:59")
    monkeypatch.delenv("VS_REDIS_URL", raising=False)
    if PG_URL:
        monkeypatch.setenv("VS_DATABASE_URL", PG_URL)
    else:
        monkeypatch.delenv("VS_DATABASE_URL", raising=False)
    s = get_settings()
    from vigisurface.db import get_engine
    from vigisurface.db.models import Base

    engine = get_engine(s)
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    return s


@pytest.fixture
def authorized(settings):
    store = DbAuthorizationStore(settings)
    store.add(Authorization(
        reference="AUT-2026-001", client="Exemple SARL",
        domaines=["exemple.fr", "*.exemple.fr"], ips=["203.0.113.10"],
        debut=date.today() - timedelta(days=1), fin=date.today() + timedelta(days=30), signee=True,
    ))
    return store


class FakeDns:
    def __init__(self, records: dict[tuple[str, str], list[str]]):
        self.records = records

    def query(self, name, rtype):
        return self.records.get((name, rtype), [])
