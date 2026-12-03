"""Inventaire logiciel : système, paquets, écosystème OSV, PURL et SBOM CycloneDX."""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
from urllib.parse import quote

from .collection import Collection


@dataclass(frozen=True)
class Package:
    kind: str            # "deb" | "rpm"
    name: str            # paquet binaire
    version: str
    source: str          # paquet source (Debian/Ubuntu) ou nom du SRPM (RPM)
    source_version: str
    arch: str


@dataclass
class OSInfo:
    id: str
    version_id: str
    id_like: str
    pretty: str

    @property
    def major(self) -> str:
        return self.version_id.split(".")[0]


def parse_os(col: Collection) -> OSInfo:
    kv = {k: v.strip('"') for k, v in col.kv("os_release").items()}
    return OSInfo(
        id=kv.get("ID", "unknown").lower(),
        version_id=kv.get("VERSION_ID", ""),
        id_like=kv.get("ID_LIKE", "").lower(),
        pretty=kv.get("PRETTY_NAME", kv.get("ID", "inconnu")),
    )


def _srpm_name(srpm: str) -> str:
    # openssl-3.0.7-25.el9_3.src.rpm -> openssl
    base = srpm[:-len(".src.rpm")] if srpm.endswith(".src.rpm") else srpm
    parts = base.rsplit("-", 2)
    return parts[0] if len(parts) == 3 else base


def parse_packages(col: Collection) -> List[Package]:
    pkgs: List[Package] = []
    for line in col.lines("packages"):
        f = line.split("\t")
        if len(f) < 6:
            continue
        kind, name, version, source, sversion, arch = f[:6]
        if kind == "deb":
            # ${source:Package} peut valoir "src (ver)" sur d'anciens dpkg
            if " (" in source:
                source, sv = source.split(" (", 1)
                sversion = sversion or sv.rstrip(")")
            pkgs.append(Package("deb", name, version, source or name, sversion or version, arch))
        elif kind == "rpm":
            src = _srpm_name(source) if source and source != "(none)" else name
            pkgs.append(Package("rpm", name, version, src, version, arch))
    return pkgs


def osv_ecosystem(os: OSInfo) -> Tuple[Optional[str], str]:
    """Retourne (écosystème OSV, remarque sur la fiabilité de la source)."""
    if os.id == "debian" and os.major:
        return f"Debian:{os.major}", "Debian Security Tracker (DSA/DLA) via OSV — tient compte des backports"
    if os.id == "ubuntu" and os.version_id:
        y, _, m = os.version_id.partition(".")
        lts = m == "04" and y.isdigit() and int(y) % 2 == 0
        eco = f"Ubuntu:{os.version_id}:LTS" if lts else f"Ubuntu:{os.version_id}"
        return eco, "Ubuntu CVE Tracker (USN) via OSV — tient compte des backports"
    if os.id == "almalinux" and os.major:
        return f"AlmaLinux:{os.major}", "AlmaLinux Errata (ALSA) via OSV"
    if os.id == "rocky" and os.major:
        return f"Rocky Linux:{os.major}", "Rocky Linux Errata (RLSA) via OSV"
    if os.id == "rhel" and os.major:
        return (f"AlmaLinux:{os.major}",
                "APPROXIMATION : errata AlmaLinux (rebuild binaire de RHEL) utilisés pour RHEL ; "
                "la source faisant foi reste 'dnf updateinfo' (section mises à jour éditeur)")
    return None, f"Distribution '{os.id}' non prise en charge par la corrélation OSV"


def query_name_version(pkg: Package) -> Tuple[str, str]:
    """Debian/Ubuntu : les avis portent sur le paquet SOURCE. RPM : sur le paquet binaire."""
    if pkg.kind == "deb":
        if pkg.source.startswith("linux-signed"):
            # Les images noyau signées (linux-signed-amd64, linux-signed-aws…) sont des enveloppes :
            # les avis portent sur le paquet source du noyau (linux, linux-aws…) et la version binaire.
            rest = pkg.source[len("linux-signed"):]
            arch_only = rest in ("", "-amd64", "-arm64", "-i386", "-armhf", "-ppc64el", "-s390x", "-mips64el")
            return ("linux" if arch_only else "linux" + rest), pkg.version
        return pkg.source, pkg.source_version
    ver = pkg.version
    if ver.startswith("0:"):
        ver = ver[2:]
    return pkg.name, ver


def purl(pkg: Package, os: OSInfo) -> str:
    ns = os.id
    ptype = "deb" if pkg.kind == "deb" else "rpm"
    version = pkg.version
    qualifiers = [f"arch={quote(pkg.arch)}", f"distro={quote(os.id)}-{quote(os.version_id)}"]
    if pkg.kind == "rpm" and ":" in version:
        epoch, version = version.split(":", 1)
        if epoch != "0":
            qualifiers.insert(1, f"epoch={epoch}")
    return f"pkg:{ptype}/{ns}/{quote(pkg.name)}@{quote(version)}?{'&'.join(qualifiers)}"


def sbom(pkgs: List[Package], os: OSInfo, host: str, timestamp: str) -> Dict:
    """SBOM CycloneDX 1.5 (format standard, réutilisable par Grype, Dependency-Track…)."""
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {"components": [{"type": "application", "name": "check_sec"}]},
            "component": {"type": "operating-system", "name": os.id, "version": os.version_id,
                          "description": os.pretty, "properties": [{"name": "hostname", "value": host}]},
        },
        "components": [
            {"type": "library", "bom-ref": purl(p, os), "name": p.name, "version": p.version,
             "purl": purl(p, os),
             "properties": [{"name": "source-package", "value": p.source},
                            {"name": "source-version", "value": p.source_version}]}
            for p in pkgs
        ],
    }
