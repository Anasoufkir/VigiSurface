from __future__ import annotations

import httpx

from ..models import Service

CRTSH_URL = "https://crt.sh/"
INTERNETDB_URL = "https://internetdb.shodan.io/"


def crtsh_subdomains(domain: str, client: httpx.Client) -> list[str]:
    try:
        r = client.get(CRTSH_URL, params={"q": f"%.{domain}", "output": "json"})
        r.raise_for_status()
        rows = r.json()
    except (httpx.HTTPError, ValueError):
        return []
    names: set[str] = set()
    for row in rows:
        for name in str(row.get("name_value", "")).splitlines():
            name = name.strip().lower().lstrip("*.")
            if name.endswith(domain):
                names.add(name)
    return sorted(names)[:200]


def internetdb(ip: str, client: httpx.Client) -> tuple[list[Service], list[str]]:
    try:
        r = client.get(f"{INTERNETDB_URL}{ip}")
        if r.status_code == 404:
            return [], []
        r.raise_for_status()
        data = r.json()
    except (httpx.HTTPError, ValueError):
        return [], []
    cpes = data.get("cpes", [])
    services = [Service(ip=ip, port=int(p), source="internetdb", cpes=cpes) for p in data.get("ports", [])]
    return services, list(data.get("vulns", []))
