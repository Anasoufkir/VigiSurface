from __future__ import annotations

import re
from dataclasses import dataclass

from .models import Service

PACKAGES = {"openssh": ("openssh", "1:")}

UBUNTU_OPENSSH = {
    "7.2p2": "Ubuntu:Pro:16.04:LTS",
    "7.6p1": "Ubuntu:Pro:18.04:LTS",
    "8.2p1": "Ubuntu:20.04:LTS",
    "8.9p1": "Ubuntu:22.04:LTS",
    "9.6p1": "Ubuntu:24.04:LTS",
}

UBUNTU_RE = re.compile(r"^(?P<up>\S+)\s+Ubuntu\s+(?P<rev>\S*ubuntu\S*)$", re.IGNORECASE)
DEBIAN_RE = re.compile(r"^(?P<up>\S+)\s+Debian\s+(?P<rev>\S+)$", re.IGNORECASE)
DEB_RELEASE_RE = re.compile(r"deb(\d+)u\d+")


@dataclass(frozen=True)
class DistroPackage:
    ecosystem: str
    name: str
    version: str
    label: str


def parse(service: Service) -> DistroPackage | None:
    product = service.product.lower()
    key = next((k for k in PACKAGES if k in product), None)
    if key is None:
        return None
    name, epoch = PACKAGES[key]
    version = service.version.strip()
    m = UBUNTU_RE.match(version)
    if m:
        eco = UBUNTU_OPENSSH.get(m["up"]) if key == "openssh" else None
        if not eco:
            return None
        full = f"{epoch}{m['up']}-{m['rev']}"
        return DistroPackage(eco, name, full, f"Ubuntu {eco.split(':')[-2]}, paquet {name} {full}")
    m = DEBIAN_RE.match(version)
    if m:
        rel = DEB_RELEASE_RE.search(m["rev"])
        if not rel:
            return None
        eco = f"Debian:{rel.group(1)}"
        full = f"{epoch}{m['up']}-{m['rev']}"
        return DistroPackage(eco, name, full, f"Debian {rel.group(1)}, paquet {name} {full}")
    return None
