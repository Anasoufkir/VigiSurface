from datetime import date, timedelta

import pytest
from pydantic import ValidationError

from vigisurface.authz import Authorization, AuthorizationError, validate_target


def make(**kw):
    base = dict(reference="aut-2026-002", client="C", domaines=["exemple.fr", "*.client.fr"],
                ips=["203.0.113.0/30"], debut=date(2026, 12, 1), fin=date(2027, 1, 31), signee=True)
    base.update(kw)
    return Authorization(**base)


def test_reference_normalisee():
    assert make().reference == "AUT-2026-002"


def test_reference_invalide():
    with pytest.raises(ValidationError):
        make(reference="X-1")


def test_couverture_domaine():
    a = make()
    assert a.covers_domain("https://Exemple.fr/")
    assert not a.covers_domain("www.exemple.fr")
    assert a.covers_domain("www.client.fr")
    assert not a.covers_domain("client.fr")
    assert not a.covers_domain("evilclient.fr")


def test_couverture_ip():
    a = make()
    assert a.covers_ip("203.0.113.2")
    assert not a.covers_ip("203.0.113.9")


def test_plage_trop_large():
    with pytest.raises(ValidationError):
        make(ips=["10.0.0.0/16"])


def test_validite():
    a = make()
    assert a.is_valid_on(date(2026, 12, 15))
    assert not a.is_valid_on(date(2027, 2, 1))
    assert not make(signee=False).is_valid_on(date(2026, 12, 15))


def test_store_cherche(authorized):
    assert authorized.find_for_target("exemple.fr").reference == "AUT-2026-001"
    with pytest.raises(AuthorizationError):
        authorized.find_for_target("autre.fr")
    with pytest.raises(AuthorizationError):
        authorized.find_for_target("exemple.fr", date.today() + timedelta(days=60))


@pytest.mark.parametrize("bad", ["-oX", "--script=vuln", "a b.fr", "127.0.0.1", "192.168.1.1", "localhost", "exemple"])
def test_cibles_refusees(bad):
    with pytest.raises(ValueError):
        validate_target(bad)


def test_cibles_acceptees():
    assert validate_target("https://WWW.Exemple.fr/page") == "www.exemple.fr"
    assert validate_target("8.8.8.8") == "8.8.8.8"
