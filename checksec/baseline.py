"""Référence (« état validé ») et détection d'écarts, rattachés à MITRE ATT&CK."""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from typing import Dict, List, Optional

from .collection import Collection
from .findings import Finding
from .inventory import Package

PRIV_GROUPS = {"root", "sudo", "wheel", "admin", "adm", "docker", "lxd", "disk", "shadow"}


def _meaningful(lines: List[str]) -> List[str]:
    return sorted({l.strip() for l in lines if l.strip() and not l.strip().startswith("#")})


def snapshot(col: Collection, pkgs: List[Package]) -> Dict:
    users = {}
    for l in col.lines("passwd"):
        f = l.split(":")
        if len(f) >= 7:
            users[f[0]] = f"uid={f[2]} gid={f[3]} home={f[5]} shell={f[6]}"
    groups = {}
    for l in col.lines("group"):
        f = l.split(":")
        if len(f) >= 4 and f[0] in PRIV_GROUPS:
            groups[f[0]] = sorted(m for m in f[3].split(",") if m)
    listening = set()
    for l in col.lines("listening"):
        f = l.split()
        if len(f) >= 5:
            proc = re.findall(r'\("([^"]+)"', l)
            listening.add(f"{f[0]} {f[4]} {','.join(sorted(set(proc)))}")
    return {
        "users": users,
        "priv_groups": groups,
        "sudoers": {p: _meaningful(c) for p, c in col.files("sudoers").items()},
        "ssh_keys": sorted({l.strip() for l in col.lines("ssh_keys") if l.strip()}),
        "cron": {p: _meaningful(c) for p, c in col.files("cron").items()},
        "systemd_units": {l.split("\t")[1]: l.split("\t")[0] for l in col.lines("systemd_units") if "\t" in l},
        "systemd_enabled": sorted({l.split()[0] for l in col.lines("systemd_enabled") if l.strip()}),
        "listening": sorted(listening),
        "file_hashes": {l.split(None, 1)[1].strip(): l.split(None, 1)[0]
                        for l in col.lines("file_hashes") if len(l.split(None, 1)) == 2},
        "ld_preload": _meaningful(col.lines("ld_preload")),
        "packages": {p.name: p.version for p in pkgs},
    }


def save(path: str, col: Collection, snap: Dict, note: str = "") -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    doc = {"host": col.hostname, "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "collected_at": col.meta.get("collected_at"), "collection_sha256": col.sha256,
           "note": note, "snapshot": snap}
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, ensure_ascii=False, sort_keys=True)


def load(path: str) -> Optional[Dict]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def _dict_diff(old: Dict, new: Dict):
    added = sorted(k for k in new if k not in old)
    removed = sorted(k for k in old if k not in new)
    changed = sorted(k for k in new if k in old and new[k] != old[k])
    return added, removed, changed


def _set_diff(old: List, new: List):
    return sorted(set(new) - set(old)), sorted(set(old) - set(new))


def compare(base_doc: Dict, cur: Dict) -> List[Finding]:
    base = base_doc["snapshot"]
    ref = f"référence du {base_doc.get('created_at', '?')}"
    out: List[Finding] = []

    def add(key, sev, title, evidence, attack, reco, cat="drift"):
        out.append(Finding(key=key, category=cat, severity=sev, title=title,
                           detail=f"Écart par rapport à la {ref}.", evidence=evidence[:30],
                           recommendation=reco, attack=attack))

    a, r, c = _dict_diff(base["users"], cur["users"])
    if a:
        add("drift:users-added", "high", f"{len(a)} compte(s) ajouté(s)", [f"+ {u} ({cur['users'][u]})" for u in a],
            ["T1136.001"], "Confirmer chaque création de compte (ticket, auteur).")
    if c:
        add("drift:users-changed", "high", f"{len(c)} compte(s) modifié(s) (UID, shell, home)",
            [f"~ {u} : {base['users'][u]} → {cur['users'][u]}" for u in c], ["T1078.003"],
            "Un compte de service passé à un shell interactif est un signal fort.")
    if r:
        add("drift:users-removed", "low", f"{len(r)} compte(s) supprimé(s)", [f"- {u}" for u in r], [],
            "Vérifier que la suppression est prévue.")

    for g in sorted(set(base["priv_groups"]) | set(cur["priv_groups"])):
        na, nr = _set_diff(base["priv_groups"].get(g, []), cur["priv_groups"].get(g, []))
        if na:
            add(f"drift:group:{g}", "high", f"Nouveau(x) membre(s) du groupe privilégié « {g} »",
                [f"+ {m}" for m in na], ["T1078.003", "T1548.003"], "Confirmer l'octroi de privilèges.")

    for path in sorted(set(base["sudoers"]) | set(cur["sudoers"])):
        na, nr = _set_diff(base["sudoers"].get(path, []), cur["sudoers"].get(path, []))
        if na or nr:
            add(f"drift:sudoers:{path}", "high", f"Règles sudo modifiées : {path}",
                [f"+ {x}" for x in na] + [f"- {x}" for x in nr], ["T1548.003"],
                "Toute règle NOPASSWD ajoutée doit être justifiée.")

    na, nr = _set_diff(base["ssh_keys"], cur["ssh_keys"])
    if na:
        add("drift:ssh-keys-added", "high", f"{len(na)} clé(s) SSH autorisée(s) ajoutée(s)",
            ["+ " + k.replace("\t", "  ") for k in na], ["T1098.004"],
            "Identifier le propriétaire de chaque clé ; une clé inconnue = accès persistant d'un tiers.")
    if nr:
        add("drift:ssh-keys-removed", "low", f"{len(nr)} clé(s) SSH retirée(s)",
            ["- " + k.replace("\t", "  ") for k in nr], [], "Vérifier que le retrait est prévu.")

    for path in sorted(set(base["cron"]) | set(cur["cron"])):
        na, nr = _set_diff(base["cron"].get(path, []), cur["cron"].get(path, []))
        if na:
            sus = any(re.search(r"(curl|wget)[^|]*\|\s*(ba)?sh|base64\s+-d|/dev/tcp/|nc\s+-e|/tmp/|/dev/shm/", x)
                      for x in na)
            add(f"drift:cron:{path}", "critical" if sus else "high",
                f"Tâche planifiée ajoutée/modifiée : {path}" + (" (motif malveillant typique)" if sus else ""),
                [f"+ {x}" for x in na] + [f"- {x}" for x in nr], ["T1053.003"],
                "Vérifier la commande, son auteur et sa finalité.")

    a, r, c = _dict_diff(base["systemd_units"], cur["systemd_units"])
    if a or c:
        add("drift:systemd-units", "high", f"Service(s) systemd local(aux) ajouté(s) ou modifié(s) : {len(a) + len(c)}",
            [f"+ {x}" for x in a] + [f"~ {x}" for x in c], ["T1543.002"], "Lire le fichier d'unité (ExecStart).")
    na, _ = _set_diff(base["systemd_enabled"], cur["systemd_enabled"])
    if na:
        add("drift:systemd-enabled", "medium", f"{len(na)} service(s) nouvellement activé(s) au démarrage",
            [f"+ {x}" for x in na], ["T1543.002"], "Confirmer l'activation.")

    na, nr = _set_diff(base["listening"], cur["listening"])
    if na:
        add("drift:listening", "high", f"{len(na)} nouveau(x) port(s) à l'écoute",
            [f"+ {x}" for x in na] + [f"- {x}" for x in nr], ["T1571"],
            "Un port inattendu peut être une porte dérobée ; vérifier le processus.")

    a, r, c = _dict_diff(base["file_hashes"], cur["file_hashes"])
    if c or a:
        pam = [p for p in c + a if p.startswith("/etc/pam.d/")]
        bins = [p for p in c + a if p.startswith(("/usr/", "/bin/", "/sbin/"))]
        add("drift:critical-files", "critical" if (pam or bins) else "high",
            f"{len(c) + len(a)} fichier(s) critique(s) modifié(s)",
            [f"~ {p}" for p in c] + [f"+ {p}" for p in a],
            (["T1556.003"] if pam else []) + (["T1554"] if bins else []),
            "Comparer avec la version de référence ; une modification de PAM ou d'un binaire "
            "d'authentification hors mise à jour est très suspecte.")

    na, _ = _set_diff(base["ld_preload"], cur["ld_preload"])
    if na:
        add("drift:ld-preload", "critical", "/etc/ld.so.preload modifié", [f"+ {x}" for x in na],
            ["T1574.006"], "Investigation immédiate.", cat="compromise")

    a, r, c = _dict_diff(base["packages"], cur["packages"])
    if a or r or c:
        out.append(Finding(
            key="info:packages-changed", category="coverage", severity="info",
            title=f"Paquets depuis la référence : {len(a)} ajouté(s), {len(r)} retiré(s), {len(c)} mis à jour",
            evidence=[f"+ {p} {cur['packages'][p]}" for p in a[:15]] + [f"- {p}" for p in r[:15]]
                     + [f"~ {p} {base['packages'][p]} → {cur['packages'][p]}" for p in c[:15]]))
    return out
