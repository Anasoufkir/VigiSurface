import os

import pytest
from sqlalchemy import create_engine, inspect

from vigisurface.db.migrate import check, downgrade, upgrade

PG_URL = os.environ.get("VS_TEST_DATABASE_URL", "")


@pytest.mark.skipif(not PG_URL, reason="VS_TEST_DATABASE_URL non défini (PostgreSQL requis)")
def test_migrations_postgresql(settings):
    from vigisurface.db import get_engine
    from vigisurface.db.models import Base

    Base.metadata.drop_all(get_engine(settings))
    with get_engine(settings).begin() as conn:
        conn.exec_driver_sql("DROP TABLE IF EXISTS alembic_version")
    upgrade(settings)
    check(settings)
    assert "scans" in inspect(create_engine(PG_URL)).get_table_names()
    downgrade(settings)
    assert inspect(create_engine(PG_URL)).get_table_names() == ["alembic_version"]
    upgrade(settings)


def test_migrations_sqlite(tmp_path, monkeypatch):
    monkeypatch.setenv("VS_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("VS_DATABASE_URL", raising=False)
    from vigisurface.config import get_settings

    s = get_settings()
    upgrade(s)
    check(s)
    downgrade(s)
    upgrade(s)
