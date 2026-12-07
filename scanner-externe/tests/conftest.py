from __future__ import annotations

from datetime import date, timedelta

import pytest

from vigisurface.authz import Authorization, AuthorizationStore
from vigisurface.config import get_settings


@pytest.fixture
def settings(tmp_path, monkeypatch):
    monkeypatch.setenv("VS_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("VS_OFFLINE", "1")
    monkeypatch.setenv("VS_SOURCE_IP", "198.51.100.7")
    return get_settings()


@pytest.fixture
def authorized(settings):
    store = AuthorizationStore(settings.authorizations_file)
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
