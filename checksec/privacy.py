"""Confidentialité des résultats.

Les rapports décrivent les faiblesses d'un serveur, ses comptes, ses clés et ses ports : ce sont des informations
sensibles. check_sec les écrit donc uniquement sur le bastion, lisibles par le seul compte qui a lancé l'audit
(fichiers 0600, dossiers 0700), et n'envoie à l'extérieur que des données publiques (noms et versions de paquets,
identifiants CVE), sans rien qui identifie le serveur.

CHECKSEC_PRIVATE=0 désactive la restriction des droits : réservé au laboratoire Docker, où les rapports
doivent être ouverts depuis la machine hôte.
"""
from __future__ import annotations

import os
from typing import Optional, Union

FILE_MODE = 0o600
DIR_MODE = 0o700

# Ce qui quitte le bastion, et ce qui n'en sort jamais (affiché dans les rapports et la documentation)
SENT = [
    ("OSV.dev", "Noms et versions des paquets installés, et l'écosystème (ex. « Debian:12 »)"),
    ("FIRST EPSS", "Identifiants des CVE trouvées (ex. « CVE-2024-1234 »)"),
    ("CISA KEV", "Rien : le catalogue public est téléchargé en entier"),
]
NEVER_SENT = ("nom ou adresse du serveur, comptes, clés SSH, règles sudo, ports, processus, configuration, "
              "résultats, rapports")


def enabled() -> bool:
    return os.environ.get("CHECKSEC_PRIVATE", "1") != "0"


def private_dir(path: str) -> None:
    os.makedirs(path, mode=DIR_MODE if enabled() else 0o755, exist_ok=True)
    if enabled():
        try:
            os.chmod(path, DIR_MODE)
        except OSError:
            pass


def write_private(path: str, data: Union[str, bytes], encoding: Optional[str] = "utf-8",
                  newline: Optional[str] = None) -> None:
    """Écrit un fichier créé directement avec les droits 0600 (jamais lisible par d'autres, même un instant)."""
    parent = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(parent):
        private_dir(parent)
    mode = FILE_MODE if enabled() else 0o644
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    if isinstance(data, bytes):
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
    else:
        with os.fdopen(fd, "w", encoding=encoding, newline=newline) as fh:
            fh.write(data)
    try:
        os.chmod(path, mode)      # fichier préexistant : on réapplique les droits
    except OSError:
        pass
